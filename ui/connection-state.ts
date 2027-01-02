// What the sidebar makes of each state of the connection that the app tells it.

import type { ConnectionState, NamedState, Snapshot } from "./types";

/// Whether the traffic takes the way it will keep: nothing is about to change it.
export function isSettled(state: ConnectionState): boolean {
  switch (state) {
    case "stopped":
    case "connected":
    case "connect_failed":
    case "disconnect_failed":
    case "silent":
      return true;
    case "connecting":
    case "reconnecting":
    case "disconnecting":
    case "checking":
      return false;
  }
}

export type Command = "start_proxy" | "stop_proxy";

/// What a click on the power button asks for: it ends whatever there is to end.
export function commandFor(state: ConnectionState): Command {
  switch (state) {
    case "stopped":
    case "connect_failed":
    case "checking":
      return "start_proxy";
    case "connecting":
    case "reconnecting":
    case "connected":
    case "disconnecting":
    case "disconnect_failed":
    case "silent":
      return "stop_proxy";
  }
}

/// Whether the sidebar offers Disconnect: the power button can only connect, and there is a block to lift or a connection
/// that may still run.
export function offersDisconnect(shown: Snapshot): boolean {
  return (shown.disconnect_lifts_block || shown.may_still_run) && commandFor(shown.state) === "start_proxy";
}

/// The text of that Disconnect.
export function disconnectTextFor(shown: Snapshot): string {
  return shown.disconnect_lifts_block ? "Disconnect (lifts the block)" : "Disconnect";
}

/// The text next to the power button.
export function statusTextFor(shown: NamedState): string {
  switch (shown.state) {
    case "stopped":
      return shown.bridge_notice ?? "Disconnected";
    case "connecting":
      return "Connecting...";
    case "reconnecting":
      return "Reconnecting...";
    case "connected":
      return "Connected";
    case "disconnecting":
      return "Disconnecting...";
    case "connect_failed":
      return "Connection failed";
    case "disconnect_failed":
      return "Disconnect failed";
    case "silent":
    case "checking":
      return shown.bridge_notice;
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
    case "silent":
      return "off";
    case "connecting":
    case "reconnecting":
    case "disconnecting":
    case "checking":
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
    // A click disconnects.
    case "silent":
      return "power-btn on";
    case "stopped":
    case "connecting":
    case "reconnecting":
    case "connected":
    case "disconnecting":
    case "checking":
      return base;
  }
}
