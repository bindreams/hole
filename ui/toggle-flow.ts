// Orchestration for the power-button toggle flow, separated from DOM
// wiring so the IPC-call + state-transition logic is unit-testable
// without DOM scaffolding. power-button.ts owns the DOM and wires
// `handlePowerClick` to call `toggleFromIdle` with a deps object
// assembled from local state.

import {
  type ConnectionState,
  type IdleState,
  isIdle,
  stateAfterFailedDisconnect,
  stateForToggleOutcome,
  type ToggleOutcome,
} from "./connection-state";
import type { Operation } from "./operation";
import type { ToastKind } from "./toast";
import { connectFailureOf, toggleFailureToast } from "./toggle-failure";

/// All side-effects `toggleFromIdle` performs flow through this object.
/// The module reads no ambient state — pass everything explicitly so
/// tests can substitute mocks for each surface (IPC, state updates,
/// toast surface).
export interface ToggleDeps {
  /// Issue an IPC command. Mirrors `@tauri-apps/api/core`'s `invoke`.
  invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  /// Issue `stop_proxy`, and resolve once the disconnect has ended. Rejects with what the user is told.
  disconnect(): Promise<ToggleOutcome>;
  /// Read the current `ConnectionState`. Used by the cancel-raced-with-
  /// success branch to detect whether the user clicked Cancel mid-start.
  getState(): ConnectionState;
  /// Apply a new `ConnectionState`. power-button.ts threads this into its
  /// DOM repaint pipeline.
  setState(next: ConnectionState): void;
  /// Enter `connection-failed`. `seq` is the newest observation's when the app gave the failure, if the app gave it.
  connectFailed(seq?: number): void;
  /// Enter `disconnecting`. `onFailure` is where a click that leaves the
  /// disconnect lands; a disconnect that fails lands there too.
  startDisconnecting(onFailure: IdleState): void;
  /// Refresh the displayed public IP. Awaited fire-and-forget at the
  /// call site so the state transition doesn't block on the
  /// get_public_ip RTT.
  updatePublicIp(): Promise<void>;
  /// Render a toast. Used for surfacing IPC failures to the user.
  showToast(message: string, kind: ToastKind): void;
  /// Resolves once the settings hold every change made so far.
  changesAnswered(): Promise<void>;
  /// Begin a new power operation, superseding any in flight. A superseded
  /// operation's late IPC continuation is fenced (see ui/operation.ts), so a
  /// stale start_proxy/stop_proxy result cannot resurrect a transition the user
  /// has escaped.
  beginOp(): Operation;
}

/// One click on Connect.
export interface ConnectAttempt {
  /// Minted at the click. The start and its Cancel carry it.
  id: string;
  /// Settles once the app has recorded the click (`ask_connect`).
  asked: Promise<void>;
}

/// Takes the connect back. Not before the app has recorded it: a cancel that overtook that would find nothing to end.
export async function cancelConnect(attempt: ConnectAttempt | undefined, invoke: ToggleDeps["invoke"]): Promise<void> {
  await attempt?.asked;
  await invoke("cancel_proxy", { attemptId: attempt?.id });
}

/// Applies an outcome, and shows the message it carries.
function settle(outcome: ToggleOutcome, deps: ToggleDeps): void {
  deps.setState(stateForToggleOutcome(outcome));
  if (typeof outcome === "object") {
    deps.showToast("unrecorded" in outcome ? outcome.unrecorded : outcome.incomplete, "error");
  }
}

/// Issue `start_proxy`/`stop_proxy` — explicit intent on the wire, so
/// the backend never re-derives direction from its own possibly-stale
/// state — and apply the resulting state transition.
///
/// The UI stays in `connecting`/`disconnecting` until the bridge IPC
/// returns; there is no client-side timeout. A wedged transition is
/// escapable by a click (see `power-button.ts` handlePowerClick) and
/// reconciled by the observation gate once the bridge speaks. Each
/// transition is owned by an `Operation`; a superseded op's late
/// continuation is fenced via `op.settle` so it cannot clobber an escape.
export async function toggleFromIdle(
  goingToConnect: boolean,
  deps: ToggleDeps,
  attempt?: ConnectAttempt,
): Promise<void> {
  const before = deps.getState();
  if (!isIdle(before)) throw new Error(`toggled while ${before}`);
  const op = deps.beginOp();
  const failedStop = stateAfterFailedDisconnect(before);
  op.settle(() => (goingToConnect ? deps.setState("connecting") : deps.startDisconnecting(failedStop)));

  const fail = (command: string, error: unknown) => {
    console.error(`${command} failed:`, error);
    op.settle(() => {
      const spec = toggleFailureToast({ error });
      deps.showToast(spec.message, spec.kind);
      if (goingToConnect) deps.connectFailed(connectFailureOf(error)?.state_seq);
      else deps.setState(failedStop);
    });
  };

  if (goingToConnect) {
    // The app holds the recorded click until a start_proxy takes it over, so a connect that ends here is taken back.
    const takeBack = () =>
      cancelConnect(attempt, deps.invoke).catch((error) => console.error("cancel_proxy failed:", error));
    try {
      // The bridge connects to what its settings say. The app waits for the changes as well, but from `start_proxy` on
      // the connect goes on without this page, and until then it ends with it.
      await deps.changesAnswered();
    } catch (error) {
      void takeBack();
      fail("waiting for the settings changes", error);
      return;
    }
    if (!op.isCurrent()) {
      void takeBack();
      return;
    }
    // The click on Cancel has taken it back.
    if (deps.getState() === "cancelling") {
      settle("cancelled", deps);
      return;
    }
  }

  // The connect carries the per-attempt id so a later Cancel can be
  // scoped to this exact start; Stop carries none (it is not cancellable).
  const command = goingToConnect ? "start_proxy" : "stop_proxy";
  let outcome: ToggleOutcome;
  try {
    await attempt?.asked;
    outcome = goingToConnect
      ? await deps.invoke<ToggleOutcome>(command, { attemptId: attempt?.id })
      : await deps.disconnect();
  } catch (error) {
    fail(command, error);
    return;
  }

  // Race: the user clicked Cancel during connecting, but the Start had
  // already succeeded at the bridge before the cancel reached it. Honor the
  // cancel intent with a follow-up Stop — but only while this connect still
  // owns the transition. If the user escaped the wedged cancel meanwhile, a
  // superseding op now owns the UI and the started proxy is reconciled by the
  // observation gate instead.
  const connected = stateForToggleOutcome(outcome) === "connected";
  if (op.isCurrent() && deps.getState() === "cancelling" && connected) {
    console.info("cancel raced with successful start — firing follow-up stop");
    const stopOp = deps.beginOp();
    const stopFailed = stateAfterFailedDisconnect("connected");
    stopOp.settle(() => deps.startDisconnecting(stopFailed));
    try {
      const stopOutcome = await deps.disconnect();
      stopOp.settle(() => settle(stopOutcome, deps));
    } catch (err) {
      console.error("follow-up stop failed:", err);
      stopOp.settle(() => {
        const spec = toggleFailureToast({ error: err });
        deps.showToast(spec.message, spec.kind);
        deps.setState(stopFailed);
      });
    }
    stopOp.settle(() => {
      deps.updatePublicIp();
    });
    return;
  }

  op.settle(() => settle(outcome, deps));
  // Fire-and-forget — the state transition has already settled; the IP
  // refresh races in the background and renders when it lands.
  op.settle(() => {
    deps.updatePublicIp();
  });
}
