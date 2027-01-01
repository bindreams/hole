// Power-button state machine + click dispatch. The toggle work itself
// lives in ./toggle-flow; this module owns the state variable, the
// DOM rendering, and the click router that decides between Start,
// Stop, and Cancel.

import { Channel, invoke } from "@tauri-apps/api/core";
import {
  type ConnectionState,
  type IdleState,
  isEffectivelyOn,
  isIdle,
  offersDisconnect,
  powerBtnClassFor,
  stateForBridge,
  statusTextFor,
  statusWordClassFor,
  type ToggleOutcome,
} from "./connection-state";
import { updatePublicIp } from "./ip-display";
import { OperationGate } from "./operation";
import { changesAnswered } from "./settings-change";
import { showToast } from "./toast";
import { type ConnectAttempt, cancelConnect, toggleFromIdle } from "./toggle-flow";
import type { BridgeConnection, ProxyStatus } from "./types";

let currentState: ConnectionState = "disconnected";
let bridgeNotice: string | null = null;
/// Whether Hole blocks the network, and the seq of the observation that said so.
let block = { seq: -1, inForce: false };
/// Whether the app says that a disconnect of its own is under way, and the seq of the observation that said so.
let ownDisconnect = { seq: -1, underWay: false };
/// The disconnects that this page has asked for and that have not ended. The app may not have told of them yet.
let unendedDisconnects = 0;
/// Where a click that leaves the running disconnect lands, as `toggleFromIdle` decided it.
let failedDisconnect: IdleState = "disconnection-failed";
/// The seq of the newest observation that the last failed connect came after.
let failedConnectSeq = -1;
let powerBtn: HTMLElement | null = null;
let statusWord: HTMLElement | null = null;
let disconnectBtn: HTMLElement | null = null;
// The connect attempt in progress. Its id is reused for the Cancel fired during
// that attempt's spinner, so the cancel ends exactly this start and no later one.
// Module-scoped because start and cancel are two separate clicks.
let currentAttempt: ConnectAttempt | undefined;

/// Fences stale transition continuations: a Tauri invoke() can't be aborted, so
/// a superseded operation's late result is dropped instead of clobbering the
/// state the user escaped to. See ui/operation.ts.
const operations = new OperationGate();

function setState(next: ConnectionState): void {
  currentState = next;
  updateConnectionUI();
}

/// `seq` is the newest one when the app gave the failure. Without it, the newest one this window has been told of.
function connectFailed(seq: number = block.seq): void {
  failedConnectSeq = seq;
  // Told on another channel before the failure, an older one may still arrive.
  lastAppliedSeq = Math.max(lastAppliedSeq, seq - 1);
  setState("connection-failed");
}

function startDisconnecting(onFailure: IdleState): void {
  failedDisconnect = onFailure;
  setState("disconnecting");
}

function updateConnectionUI(): void {
  if (!powerBtn || !statusWord || !disconnectBtn) return;
  powerBtn.className = powerBtnClassFor(currentState);
  statusWord.className = statusWordClassFor(currentState);
  statusWord.textContent =
    currentState === "disconnected" && bridgeNotice !== null ? bridgeNotice : statusTextFor(currentState);
  disconnectBtn.hidden = !offersDisconnect(currentState, block.inForce);
}

async function handlePowerClick(): Promise<void> {
  // Click during connecting → fire cancel. Stays under the in-flight connect
  // operation (no new op) so toggle-flow's cancel-race arm still owns it; the
  // pending start_proxy lives in toggleFromIdle() and `cancel_proxy` races it
  // on a fresh bridge connection. The rejection is logged only: a cancel
  // transport failure says nothing about the pending start, which owns the
  // outcome — the cancel-race arm honors the cancel if the start raced to
  // success, the connect's catch lands connection-failed if it failed, and
  // `cancelling` stays interactive so a hung start is one click from escape.
  // Changing state here would disarm the race arm and strand the user connected
  // against their cancel.
  if (currentState === "connecting") {
    setState("cancelling");
    cancelConnect(currentAttempt, invoke).catch((err) => console.error("cancel_proxy failed:", err));
    return;
  }

  // Click in a wedged transition → escape. cancel_proxy/stop_proxy may never
  // settle (a start hung in an uninterruptible phase, or a stop wedged in the
  // ordered teardown), so the transition needs an explicit user-driven exit.
  // Mint a fresh op to fence the wedged continuation, land in an idle state, and
  // let the observation gate reconcile the truth: cancelling → disconnected (never
  // claims the tunnel is up, nor that a connect failed), disconnecting →
  // disconnection-failed (never claims it is down), or the idle state it began in
  // when nothing was running.
  if (currentState === "cancelling") {
    operations.begin();
    setState("disconnected");
    showToast("Cancelling is taking too long. The connection may still come up — try again.", "error");
    return;
  }
  if (currentState === "disconnecting") {
    operations.begin();
    setState(failedDisconnect);
    // `bridge-disconnecting`: this page does not know what there was before it.
    const maybeOn = isEffectivelyOn(failedDisconnect) || failedDisconnect === "bridge-disconnecting";
    const left = maybeOn ? "The proxy may still be active" : "The network may still be blocked";
    showToast(`Disconnecting is taking too long. ${left} — try again.`, "error");
    return;
  }

  // Idle state — start or stop based on whether the proxy is
  // effectively on. Retry paths (connection-failed, disconnection-failed)
  // are treated as their base idle states for the purpose of this dispatch.
  // While a disconnect of this app is under way, every click is for that one: it joins it.
  await toggle(!isEffectivelyOn(currentState) && !isOwnDisconnectUnderWay());
}

function isOwnDisconnectUnderWay(): boolean {
  return unendedDisconnects > 0 || ownDisconnect.underWay;
}

/// The app records the click first, so that an Unblock Network or a Cancel clicked after it takes it back, however long
/// `start_proxy` waits.
function askConnect(): ConnectAttempt {
  const id = crypto.randomUUID();
  return { id, asked: invoke("ask_connect", { attemptId: id }) };
}

/// What `stop_proxy` sends once it has ended. Must match `crates/hole/src/tray.rs::StopAnswer`.
type StopAnswer = { ended: ToggleOutcome } | { failed: string };

async function disconnect(): Promise<ToggleOutcome> {
  unendedDisconnects += 1;
  try {
    return await new Promise((resolve, reject) => {
      const done = new Channel<StopAnswer>();
      done.onmessage = (answer) => ("ended" in answer ? resolve(answer.ended) : reject(answer.failed));
      invoke("stop_proxy", { done }).catch(reject);
    });
  } finally {
    unendedDisconnects -= 1;
  }
}

async function toggle(goingToConnect: boolean): Promise<void> {
  currentAttempt = goingToConnect ? askConnect() : undefined;
  await toggleFromIdle(
    goingToConnect,
    {
      invoke,
      disconnect,
      getState: () => currentState,
      setState,
      connectFailed,
      startDisconnecting,
      updatePublicIp,
      showToast,
      changesAnswered,
      beginOp: () => operations.begin(),
    },
    currentAttempt,
  );
}

/** Initialize: bind DOM refs + click listeners. */
export function initPowerButton(): void {
  powerBtn = document.getElementById("power-btn");
  statusWord = document.getElementById("status-word");
  disconnectBtn = document.getElementById("disconnect-btn");
  powerBtn?.addEventListener("click", handlePowerClick);
  disconnectBtn?.addEventListener("click", () => toggle(false));
}

/// The seq of the newest applied observation. Observations arrive on two
/// unordered channels (the status poll and `proxy-state-changed` events);
/// applying them monotonically by the backend's commit seq means an
/// out-of-order arrival can never render an older state.
let lastAppliedSeq = -1;

/**
 * Apply a `(seq, connection)` observation from either the periodic status
 * poll or a `proxy-state-changed` event. `notice` names a bridge that did
 * not answer; it replaces "Disconnected" in the status word. `blocked` is
 * whether Hole blocks the network; it is taken mid-transition too, since no
 * transition owns it. `releasedAt` is the seq of the last Disconnect or Unblock
 * that the bridge carried out for this app. `ownDisconnectUnderWay` is whether
 * `connection` tells of a Disconnect of this app; it too is taken mid-transition.
 *
 * An observation whose seq is not newer than the last applied one is
 * dropped — including a re-observation of the unchanged truth, which
 * keeps a `disconnection-failed` cue visible until the state actually
 * changes instead of repainting it on the next poll. A `connection-failed`
 * cue stays until the bridge says something else than stopped, or a later
 * Disconnect or Unblock ends it.
 *
 * Only overwrites `currentState` when the current state is IDLE.
 * Transition states (`connecting`/`cancelling`/`disconnecting`) are
 * short-lived, carry their own owning IPC promise in `handlePowerClick`,
 * and must not be clobbered by an observation landing mid-transition.
 *
 * Returns `{ state, changed }` where `changed` is true iff this
 * observation itself caused a state change (not including click-driven
 * transitions applied between observations). `main.ts` uses this to know
 * when to refresh the public IP.
 */
export function applyProxyStateObservation(
  seq: number,
  connection: BridgeConnection,
  error: string | null = null,
  notice: string | null = null,
  blocked = false,
  releasedAt = 0,
  ownDisconnectUnderWay = false,
): { state: ConnectionState; changed: boolean } {
  if (seq <= lastAppliedSeq) {
    return { state: currentState, changed: false };
  }
  if (seq > block.seq) {
    block = { seq, inForce: blocked };
    updateConnectionUI();
  }
  if (seq > ownDisconnect.seq) ownDisconnect = { seq, underWay: ownDisconnectUnderWay };
  if (!isIdle(currentState)) {
    // Mid-transition: do NOT consume this seq. A transition state carries its
    // own owning IPC promise; consuming the seq here would permanently gate out
    // the later observation that must reconcile an escaped transition once the
    // bridge settles (the backend bumps seq only on a CHANGE, so the
    // same committed truth never re-arrives with a newer seq).
    return { state: currentState, changed: false };
  }
  lastAppliedSeq = seq;
  // The user has left that disconnect, and been told to try again.
  if (ownDisconnectUnderWay && unendedDisconnects > 0) return { state: currentState, changed: false };
  const prior = currentState;
  const reported = stateForBridge(connection);
  // Both say that nothing runs, and only this one says that the user's connect failed. A bridge that did not answer is
  // named all the same.
  const stillFailed =
    prior === "connection-failed" && reported === "disconnected" && notice === null && releasedAt <= failedConnectSeq;
  const polled = stillFailed ? prior : reported;
  const priorNotice = bridgeNotice;
  bridgeNotice = notice;
  if (polled === prior) {
    // The name alone is no change of the connection.
    if (notice !== priorNotice) updateConnectionUI();
    return { state: currentState, changed: false };
  }
  setState(polled);
  // Exactly-once death cue: a genuine on->off transition carrying a
  // reason, whether it is first seen while the bridge still ends the dead
  // session or after. The seq gate fires this once per seq across BOTH channels
  // (poll + event), `isEffectivelyOn(prior)` excludes connection-failed and
  // startup-into-dead, and `error` is non-null only on an out-of-band death
  // (the path-free sentinel — see commands::map_status_response).
  if (!isEffectivelyOn(polled) && isEffectivelyOn(prior) && error != null) {
    showToast(error, "error");
  }
  return { state: currentState, changed: true };
}

/** Update the connection state from a periodic proxy status poll. */
export function updateProxyStatus(status: ProxyStatus): { state: ConnectionState; changed: boolean } {
  return applyProxyStateObservation(
    status.state_seq,
    status.state,
    status.error,
    status.bridge_notice,
    status.block_in_force,
    status.released_at,
    status.own_disconnect,
  );
}

/** Returns the current connection state. */
export function getConnectionState(): ConnectionState {
  return currentState;
}
