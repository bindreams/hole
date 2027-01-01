// What the sidebar makes of each state of the connection that the app tells it.

import type { ConnectionState } from "./types";

/// Whether the traffic takes the way it will keep: nothing is about to change it.
export function isSettled(state: ConnectionState): boolean {
  switch (state) {
    case "stopped":
    case "connected":
    case "connect_failed":
    case "disconnect_failed":
      return true;
    case "connecting":
    case "disconnecting":
      return false;
  }
}

export type Command = "start_proxy" | "stop_proxy";

/// What a click on the power button asks for: it ends whatever there is to end.
export function commandFor(state: ConnectionState): Command {
  switch (state) {
    case "stopped":
    case "connect_failed":
      return "start_proxy";
    case "connecting":
    case "connected":
    case "disconnecting":
    case "disconnect_failed":
      return "stop_proxy";
  }
}

/// Whether the sidebar offers Disconnect: Hole blocks the network while nothing runs, so the power button can only
/// connect.
export function offersDisconnect(state: ConnectionState, blockInForce: boolean): boolean {
  return blockInForce && commandFor(state) === "start_proxy";
}

/// The text next to the power button. `notice` names a bridge that did not answer.
export function statusTextFor(state: ConnectionState, notice: string | null): string {
  switch (state) {
    case "stopped":
      return notice ?? "Disconnected";
    case "connecting":
      return "Connecting...";
    case "connected":
      return "Connected";
    case "disconnecting":
      return "Disconnecting...";
    case "connect_failed":
      return "Connection failed";
    case "disconnect_failed":
      return "Disconnect failed";
  }
}

/// CSS class for the `#status-word` element, which gives the text its color.
export function statusWordClassFor(state: ConnectionState): string {
  switch (state) {
    case "connected":
    case "disconnect_failed":
      return "on";
    case "stopped":
    case "connect_failed":
      return "off";
    case "connecting":
    case "disconnecting":
      return "transitioning";
  }
}

/// CSS class for the `#power-btn` element. A failure flashes for a moment.
export function powerBtnClassFor(state: ConnectionState): string {
  const base = `power-btn ${statusWordClassFor(state)}`;
  switch (state) {
    case "connect_failed":
      return `${base} failed-off`;
    case "disconnect_failed":
      return `${base} failed-on`;
    case "stopped":
    case "connecting":
    case "connected":
    case "disconnecting":
      return base;
  }
}

/// Whether the connection that there was in `before` is gone in `after`, or going.
export function hasEnded(before: ConnectionState, after: ConnectionState): boolean {
  const ran = before === "connecting" || before === "connected" || before === "disconnect_failed";
  return ran && (after === "stopped" || after === "disconnecting");
}
