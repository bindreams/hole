// The system-wide settings as the dashboard shows them, and the queue its changes go through.
//
// A control edits `settings` and calls `sendChange`. What the bridge has replaces that copy once no change is under
// way, which is also what puts a refused control back.

import { invoke } from "@tauri-apps/api/core";
import { showToast } from "./toast";
import type { SettingsChange, ShownSettings, SystemSettings } from "./types";

/** What the controls show. `null` when the bridge has not shown its settings to this account. */
export let settings: SystemSettings | null = null;

/** What to tell the user about `settings`, or `null`. */
export let settingsNotice: string | null = null;

let onReplaced = () => {};

/** `render` runs each time `settings` was replaced by what the bridge has. */
export function onSettingsReplaced(render: () => void) {
  onReplaced = render;
}

/// Numbers the questions, so that only the answer to the newest one counts.
let asked = 0;

/** Shows the settings that the bridge has, unless a change is under way: its end calls this again. */
export async function refreshSettings(): Promise<void> {
  const question = ++asked;
  let shown: ShownSettings;
  try {
    shown = await invoke<ShownSettings>("get_settings");
  } catch (err) {
    console.error("get_settings failed:", err);
    showToast(`Failed to load the settings: ${err}`, "error");
    return;
  }
  if (question !== asked || underWay.size > 0) return;
  settings = shown.kind === "none" ? null : shown.settings;
  settingsNotice = shown.kind === "read" ? null : shown.notice;
  onReplaced();
}

// Changes =============================================================================================================

/// How many changes of each control are not answered yet, by its key.
const underWay = new Map<string, number>();

let queue: Promise<void> = Promise.resolve();

/**
 * Sends one change after those before it, and says why if it is refused. `key` names the control that made it, which
 * shows "Saving…" meanwhile (`showsSaving`). Resolves once the controls show the outcome.
 */
export async function sendChange(change: SettingsChange, key: string): Promise<void> {
  underWay.set(key, (underWay.get(key) ?? 0) + 1);
  paintSaving();
  queue = queue.then(async () => {
    try {
      await invoke("change_settings", { change });
    } catch (err) {
      console.error("change_settings failed:", err);
      showToast(`${err}`, "error");
    }
    const left = underWay.get(key)! - 1;
    if (left > 0) underWay.set(key, left);
    else underWay.delete(key);
    paintSaving();
  });
  await queue;
  if (underWay.size === 0) await refreshSettings();
}

/** Resolves once every change made so far is stored or refused. */
export function changesSent(): Promise<void> {
  return queue;
}

/** Makes `el` show "Saving…" while a change with this `key` is under way. */
export function showsSaving(el: HTMLElement, key: string) {
  el.dataset.saves = key;
  paintSavingOn(el);
}

function paintSaving() {
  for (const el of document.querySelectorAll<HTMLElement>("[data-saves]")) paintSavingOn(el);
}

function paintSavingOn(el: HTMLElement) {
  if (underWay.has(el.dataset.saves!)) el.setAttribute("aria-busy", "true");
  else el.removeAttribute("aria-busy");
}
