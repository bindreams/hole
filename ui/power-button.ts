// The power button: it draws what the app says of the connection, and hands the app the clicks.

import { Channel, invoke } from "@tauri-apps/api/core";
import {
  type Command,
  commandFor,
  disconnectTextFor,
  isSettled,
  offersDisconnect,
  powerBtnClassFor,
  statusTextFor,
  statusWordClassFor,
} from "./connection-state";
import { updatePublicIp } from "./ip-display";
import { applySnapshot, newestSnapshot, onSnapshot } from "./snapshot";
import { showToast } from "./toast";
import type { Snapshot } from "./types";

/** Initialize: draw each snapshot, and bind the click listeners. */
export function initPowerButton(): void {
  onSnapshot(draw);
  document.getElementById("power-btn")!.addEventListener("click", () => click(powerCommand));
  document.getElementById("disconnect-btn")!.addEventListener("click", () => click(() => "stop_proxy"));
}

function draw(next: Snapshot, before: Snapshot): void {
  paint(next);
  // A dashboard that has just opened is not told of what came before it.
  if (before.seq >= 0 && next.breakdown !== null && next.breakdown.seq > before.seq) {
    showToast(next.breakdown.reason, "error");
  }
  if (next.state !== before.state && isSettled(next.state)) void updatePublicIp();
}

function paint(shown: Snapshot): void {
  const { state } = shown;
  const word = document.getElementById("status-word")!;
  word.textContent = statusTextFor(shown);
  word.className = statusWordClassFor(state);
  document.getElementById("power-btn")!.className = powerBtnClassFor(state);
  const disconnect = document.getElementById("disconnect-btn")!;
  disconnect.textContent = disconnectTextFor(shown);
  disconnect.hidden = !offersDisconnect(shown);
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
  const { state } = newestSnapshot();
  // A disconnect that hangs looks as if the click did nothing.
  if (state === "disconnecting") {
    showToast("Hole is still disconnecting. The connection may still be active.", "info");
  }
  return commandFor(state);
}

/// The app answers at once, with what it shows from the click on. What else there is to tell comes once the request has
/// ended.
async function send(command: Command): Promise<void> {
  const done = new Channel<string | null>();
  done.onmessage = (text) => {
    if (text !== null) tell(command, text);
  };
  try {
    applySnapshot(await invoke<Snapshot>(command, { done }));
  } catch (err) {
    tell(command, String(err));
  }
}

function tell(command: Command, text: string): void {
  console.error(`${command}:`, text);
  showToast(text, "error");
}
