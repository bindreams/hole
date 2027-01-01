// The system-wide settings as the dashboard shows them, and what became of its changes to them.
//
// A control edits `settings` and calls `sendChange`. What the bridge has replaces that copy once no change is under
// way, which is also what puts a refused control back.

import { Channel, invoke } from "@tauri-apps/api/core";
import { showToast } from "./toast";
import type { ChangeAnswer, PageFailure, SettingsChange, ShownSettings, SystemSettings, Theme } from "./types";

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
  settingsNotice = shown.notice;
  onReplaced();
}

// Changes =============================================================================================================

/// The commands that take a change, and what each takes.
interface ChangeCommands {
  change_settings: { change: SettingsChange };
  set_theme: { theme: Theme };
}

/**
 * Hands a change to the app, which from then on carries it out after the ones before it, even if this page is gone.
 * Call it where the user makes the change. Says why if the change failed, and resolves to whether it is kept.
 */
export async function makeChange<C extends keyof ChangeCommands>(
  command: C,
  change: ChangeCommands[C],
): Promise<boolean> {
  const answer = await answerTo(command, change);
  if (answer.kind === "failed") {
    console.error(`${command} failed:`, answer.text);
    showToast(answer.text, "error");
    if (answer.id !== null) {
      invoke("failure_shown", { id: answer.id }).catch((err) => console.error("failure_shown failed:", err));
    }
  }
  return answer.kind === "kept";
}

function answerTo<C extends keyof ChangeCommands>(command: C, change: ChangeCommands[C]): Promise<ChangeAnswer> {
  return new Promise((resolve) => {
    const done = new Channel<ChangeAnswer>();
    done.onmessage = resolve;
    invoke(command, { ...change, done }).catch((err: PageFailure | string) =>
      // Tauri itself refuses a call with a text.
      resolve({ kind: "failed", ...(typeof err === "string" ? { text: err, id: null } : err) }),
    );
  });
}

/// How many changes of each control are not answered yet, by its key.
const underWay = new Map<string, number>();

let allAnswered: Promise<unknown> = Promise.resolve();

/**
 * Makes one change of the settings. `key` names the control that made it, which shows "Saving…" meanwhile
 * (`showsSaving`). Resolves once the controls show the outcome.
 */
export async function sendChange(change: SettingsChange, key: string): Promise<void> {
  const answered = makeChange("change_settings", { change });
  underWay.set(key, (underWay.get(key) ?? 0) + 1);
  paintSaving();
  allAnswered = Promise.all([allAnswered, answered]);
  await answered;
  const left = underWay.get(key)! - 1;
  if (left > 0) underWay.set(key, left);
  else underWay.delete(key);
  paintSaving();
  if (underWay.size === 0) await refreshSettings();
}

/** Resolves once every change of the settings made so far is stored or refused. */
export async function changesAnswered(): Promise<void> {
  await allAnswered;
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
