// Connection state machine for the sidebar power button.
//
// The power button has seven states — four idle (Disconnected, Connected,
// ConnectionFailed, DisconnectionFailed) and three transition states
// (Connecting, Disconnecting, Cancelling). This module owns the state
// type, the text/CSS mapping, and the small set of predicates that the
// DOM-wiring layer (`power-button.ts`) uses to decide what to render.
//
// Transition/cancellation semantics live on the exported predicates
// below and in `toggle-flow.ts`.

export type ConnectionState =
  | "disconnected" //       red,       "Disconnected",       click → start
  | "connecting" //         spinner,   "Connecting...",      click → cancel
  | "cancelling" //         spinner,   "Cancelling...",      click → escape (connection-failed)
  | "connected" //          green,     "Connected",          click → stop
  | "disconnecting" //      spinner,   "Disconnecting...",   click → escape (disconnection-failed)
  | "connection-failed" //  red,       "Connection failed",  click → start (retry)
  | "disconnection-failed"; // green,  "Disconnect failed",  click → stop  (retry)

export type IdleState = Exclude<ConnectionState, "connecting" | "cancelling" | "disconnecting">;

/// Idle states never have a pending IPC request. Polling may overwrite
/// state only when the current state is in this set — transition states
/// must not be clobbered mid-flight.
export const IDLE_STATES: ReadonlySet<ConnectionState> = new Set<IdleState>([
  "disconnected",
  "connected",
  "connection-failed",
  "disconnection-failed",
]);

export function isIdle(state: ConnectionState): state is IdleState {
  return IDLE_STATES.has(state);
}

/// Transition states show a spinner. All three are interactive: a click in
/// `connecting` fires `cancel_proxy`; a click in `cancelling`/`disconnecting`
/// escapes a wedged transition (see `power-button.ts` handlePowerClick).
export const TRANSITION_STATES = new Set<ConnectionState>(["connecting", "disconnecting", "cancelling"]);

/// Backend `ToggleOutcome` (Rust enum, lowercase-serialized).
/// Must match `crates/hole/src/tray.rs::ToggleOutcome`. `incomplete`: the
/// proxy is stopped, and the text says what the disconnect could not undo.
/// `unrecorded`: the proxy is running, and the text says that the bridge could
/// not save that it is wanted.
export type ToggleOutcome = "running" | "stopped" | "cancelled" | { incomplete: string } | { unrecorded: string };

/// True if the UI represents the proxy as "running" for the user — i.e.
/// clicking the button should initiate a disconnect. True for `connected`
/// and for `disconnection-failed` (proxy still up because a stop failed).
export function isEffectivelyOn(state: ConnectionState): boolean {
  return state === "connected" || state === "disconnection-failed";
}

/// Whether the sidebar offers Disconnect: Hole blocks the network while nothing runs, so the power button can only
/// connect.
export function offersDisconnect(state: ConnectionState, blockInForce: boolean): boolean {
  return blockInForce && isIdle(state) && !isEffectivelyOn(state);
}

/// The state a disconnect that failed, or that the user left, settles in. With nothing running before it, it had
/// only a block to lift, so there is still no connection to claim.
export function stateAfterFailedDisconnect(before: IdleState): IdleState {
  switch (before) {
    case "disconnected":
    case "connection-failed":
      return before;
    case "connected":
    case "disconnection-failed":
      return "disconnection-failed";
  }
}

/// Human-readable status text shown next to the power button.
export function statusTextFor(state: ConnectionState): string {
  switch (state) {
    case "disconnected":
      return "Disconnected";
    case "connecting":
      return "Connecting...";
    case "cancelling":
      return "Cancelling...";
    case "connected":
      return "Connected";
    case "disconnecting":
      return "Disconnecting...";
    case "connection-failed":
      return "Connection failed";
    case "disconnection-failed":
      return "Disconnect failed";
  }
}

/// CSS class for the `#status-word` element. Drives the text color: on
/// = green, off = red, transitioning = neutral/muted.
export function statusWordClassFor(state: ConnectionState): string {
  switch (state) {
    case "connected":
    case "disconnection-failed":
      return "on";
    case "disconnected":
    case "connection-failed":
      return "off";
    case "connecting":
    case "cancelling":
    case "disconnecting":
      return "transitioning";
  }
}

/// CSS class for the `#power-btn` element. The button has three base
/// modes (on / off / transitioning) plus a short-lived "failed" flash on
/// top of on/off.
export function powerBtnClassFor(state: ConnectionState): string {
  switch (state) {
    case "connected":
      return "power-btn on";
    case "disconnection-failed":
      return "power-btn on failed-on";
    case "disconnected":
      return "power-btn off";
    case "connection-failed":
      return "power-btn off failed-off";
    case "connecting":
    case "cancelling":
    case "disconnecting":
      return "power-btn transitioning";
  }
}

/// Map the backend-side `ToggleOutcome` variants (serialized lowercase)
/// to the frontend state that should result when a toggle succeeds.
export function stateForToggleOutcome(outcome: ToggleOutcome): ConnectionState {
  if (typeof outcome === "object") return "unrecorded" in outcome ? "connected" : "disconnected";
  switch (outcome) {
    case "running":
      return "connected";
    case "stopped":
      return "disconnected";
    case "cancelled":
      // Cancelled connect settles into the idle disconnected state.
      return "disconnected";
  }
}

/// Derive the state the sidebar should be in given a `running` flag from
/// the periodic status poll. Used by `updateProxyStatus` when the current
/// UI state is idle (the poll never overwrites a transition state).
export function stateForPolledRunning(running: boolean): ConnectionState {
  return running ? "connected" : "disconnected";
}
