// The power button: it draws what the app says of the connection, and hands the app the clicks.

import { Channel, invoke } from "@tauri-apps/api/core";
import {
  type Command,
  commandFor,
  isSettled,
  offersDisconnect,
  powerBtnClassFor,
  statusTextFor,
  statusWordClassFor,
} from "./connection-state";
import { updatePublicIp } from "./ip-display";
import { showToast } from "./toast";
import type { Snapshot } from "./types";

/// The newest snapshot. This one is older than any of the app's.
let shown: Snapshot = { seq: -1, state: "stopped", bridge_notice: null, breakdown: null, block_in_force: false };

/// Shows what the app answers to a click, as whatever else it says is shown.
let show: (next: Snapshot) => void;

/** Initialize: bind the click listeners. `showSnapshot` shows a snapshot everywhere, with `applySnapshot` for its part. */
export function initPowerButton(showSnapshot: (next: Snapshot) => void): void {
  show = showSnapshot;
  document.getElementById("power-btn")!.addEventListener("click", () => click(powerCommand));
  document.getElementById("disconnect-btn")!.addEventListener("click", () => click(() => "stop_proxy"));
}

/**
 * Shows what the app says, unless something newer is shown: snapshots come with each poll, as events and as the answers to
 * clicks, and overtake each other. Answers whether it is shown.
 */
export function applySnapshot(next: Snapshot): boolean {
  if (next.seq <= shown.seq) return false;
  const before = shown;
  shown = next;
  paint();
  // A dashboard that has just opened is not told of what came before it.
  if (before.seq >= 0 && next.breakdown !== null && next.breakdown.seq > before.seq) {
    showToast(next.breakdown.reason, "error");
  }
  if (next.state !== before.state && isSettled(next.state)) void updatePublicIp();
  return true;
}

function paint(): void {
  const { state, bridge_notice, block_in_force } = shown;
  const word = document.getElementById("status-word")!;
  word.textContent = statusTextFor(state, bridge_notice);
  word.className = statusWordClassFor(state);
  document.getElementById("power-btn")!.className = powerBtnClassFor(state);
  document.getElementById("disconnect-btn")!.hidden = !offersDisconnect(state, block_in_force);
}

// Clicks ==============================================================================================================

/// Resolves once the app has taken every click made so far, and what it did is shown.
let clicksTaken = Promise.resolve();

/// A click means what is shown once the clicks before it have taken effect: the second one of a double click takes back
/// what the first one asked for.
function click(command: () => Command): void {
  clicksTaken = clicksTaken.then(() => send(command()));
}

function powerCommand(): Command {
  // A disconnect that hangs looks as if the click did nothing.
  if (shown.state === "disconnecting") {
    showToast("Hole is still disconnecting. The connection may still be active.", "info");
  }
  return commandFor(shown.state);
}

/// The app answers at once, with what it shows from the click on. What else there is to tell comes once the request has
/// ended.
async function send(command: Command): Promise<void> {
  const done = new Channel<string | null>();
  done.onmessage = (text) => {
    if (text !== null) tell(command, text);
  };
  try {
    show(await invoke<Snapshot>(command, { done }));
  } catch (err) {
    tell(command, String(err));
  }
}

function tell(command: Command, text: string): void {
  console.error(`${command}:`, text);
  showToast(text, "error");
}
