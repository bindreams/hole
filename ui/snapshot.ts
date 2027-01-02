// The newest snapshot of the connection that the app has sent, and what draws it.

import type { Snapshot } from "./types";

type Draw = (next: Snapshot, before: Snapshot) => void;

/// This one is older than any of the app's.
let newest: Snapshot = {
  seq: -1,
  state: "stopped",
  bridge_notice: null,
  bridge_answers: true,
  breakdown: null,
  disconnect_lifts_block: false,
  may_still_run: false,
};
const drawn: Draw[] = [];

/** Calls `draw` with each snapshot that is shown, and the one before it. */
export function onSnapshot(draw: Draw): void {
  drawn.push(draw);
}

/**
 * Shows what the app says, unless something newer is shown: snapshots come with each poll, as events and as the answers to
 * clicks, and overtake each other.
 */
export function applySnapshot(next: Snapshot): void {
  if (next.seq <= newest.seq) return;
  const before = newest;
  newest = next;
  for (const draw of drawn) draw(next, before);
}

export function newestSnapshot(): Snapshot {
  return newest;
}
