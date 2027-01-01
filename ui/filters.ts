// Filters section: filter rules table with in-place editing, drag reorder,
// test filtering, add/delete rules.

import { invoke } from "@tauri-apps/api/core";
import { menuKeydown } from "./menu-keys";
import { sendChange, settings, showsSaving } from "./settings-change";
import type { FilterEvaluation, FilterRule, InvalidFilter, SettingsChange, StoredRule } from "./types";

// Constants ===========================================================================================================

const MATCH_TYPES = [
  { value: "exactly", label: "exactly" },
  { value: "with_subdomains", label: "with subdomains" },
  { value: "wildcard", label: "wildcard" },
  { value: "subnet", label: "subnet" },
];

const ACTION_TYPES = [
  { value: "proxy", label: "Proxy" },
  { value: "bypass", label: "Bypass" },
  { value: "block", label: "Block" },
];

/// What happens to everything that no rule matches, shown as the first rule. It is not in the settings, so no change
/// can name it.
const DEFAULT_RULE: FilterRule = { address: "*", matching: "wildcard", action: "proxy" };

/** Map internal values to display labels. */
function matchLabel(value: string): string {
  const entry = MATCH_TYPES.find((m) => m.value === value);
  return entry ? entry.label : value;
}

function actionLabel(value: string): string {
  const entry = ACTION_TYPES.find((a) => a.value === value);
  return entry ? entry.label : value;
}

// DOM references ======================================================================================================

const tbody = document.getElementById("filter-tbody")!;
const addBtn = document.getElementById("filter-add-btn") as HTMLButtonElement;
const testInput = document.getElementById("test-input") as HTMLInputElement;
const testResult = document.getElementById("test-result")!;

// State ===============================================================================================================

/** The menu of a cell. `_openedBy` is the click that opened it, `null` for a key. */
type Dropdown = HTMLDivElement & { _td?: HTMLTableCellElement; _openedBy?: MouseEvent | null };

/** Currently open dropdown element, or null. */
let openDropdown: Dropdown | null = null;

/** The address being typed, or null. `original` is what it was when the edit began. */
let editing: { id: string; input: HTMLInputElement; original: string } | null = null;

/** A new rule whose address is still being typed: shown last, and not in the settings yet. */
let draft: StoredRule | null = null;

/** The stored rules as they were last rendered; null when there were no settings. */
let rendered: StoredRule[] | null = null;

/** The rules that have a row, in order. The default rule's row is before them. */
function editableRules(): StoredRule[] {
  const stored = settings?.filters ?? [];
  return draft ? [...stored, draft] : stored;
}

function ruleOf(id: string): StoredRule | undefined {
  return editableRules().find((r) => r.id === id);
}

function rowOf(id: string): HTMLTableRowElement | undefined {
  // Compared as a dataset value, so the id needs no CSS escaping.
  return [...tbody.querySelectorAll<HTMLTableRowElement>("tr")].find((tr) => tr.dataset.ruleId === id);
}

// Invalid-filter badges ===============================================================================================

/// The rules that the bridge could not use, from the latest status poll. They may be from before a change, or from
/// after one that is not shown here yet, so each carries the rule it is about.
let invalidFilters: InvalidFilter[] = [];

/// Latest dropped-rule list from the status poll; repaints the badges. `null`
/// means the bridge could not vouch this poll (a non-Status arm) — keep the
/// last-known badges instead of blinking them off on a transient hiccup
/// (mirrors the capability dots).
export function setInvalidFilters(list: InvalidFilter[] | null): void {
  if (list === null) return;
  invalidFilters = list;
  applyInvalidFilterBadges();
}

/// Targeted badge paint: add/remove a `.filter-invalid` marker on each row.
/// NOT a full re-render — it must not cancel a drag, close a
/// dropdown, or commit a half-typed edit on the status poll. Derives purely from
/// the current rows + the cache, so it is correct however it is reached.
function applyInvalidFilterBadges(): void {
  for (const tr of tbody.querySelectorAll<HTMLTableRowElement>("tr")) {
    tr.querySelector(".filter-invalid")?.remove();
    const stored = settings?.filters.find((r) => r.id === tr.dataset.ruleId);
    const err = stored && invalidFilters.find((f) => sameRule(f.rule, stored.rule))?.error;
    const host = tr.querySelector(".cp-addr");
    if (err === undefined || !host) continue;
    const badge = document.createElement("span");
    badge.className = "filter-invalid";
    badge.textContent = "⚠"; // ⚠
    badge.title = `Rule not applied: ${err}`;
    badge.setAttribute("aria-label", `Rule not applied: ${err}`);
    host.appendChild(badge);
  }
}

// Changes =============================================================================================================

/** Sends a change of the rule `id`, which `settings` already shows. */
function sendRuleChange(id: string, change: SettingsChange) {
  void sendChange(change, savingKey(id));
}

function savingKey(id: string): string {
  return `rule ${id}`;
}

/** Takes the rule `id` out of the settings. */
function removeRule(id: string) {
  if (!settings) return;
  settings.filters = settings.filters.filter((r) => r.id !== id);
  sendRuleChange(id, { delete_rule: { id } });
}

// Rendering ===========================================================================================================

function sameRule(a: FilterRule, b: FilterRule): boolean {
  return a.address === b.address && a.matching === b.matching && a.action === b.action;
}

function sameRules(a: StoredRule[] | null, b: StoredRule[] | null): boolean {
  if (a === null || b === null || a.length !== b.length) return a === b;
  return a.every(({ id, rule }, i) => id === b[i].id && sameRule(rule, b[i].rule));
}

/// Whether the primary button is pressed, anywhere in the document.
let pressed = false;
/// Whether `renderFilters` waits for the release.
let renderWaits = false;

/**
 * Re-renders the table, once no pointer is pressed: a click is lost when the pressed element is replaced or moves
 * before the release.
 */
function renderWhenReleased() {
  // A drag goes on over rows that the re-render takes away, so it ends at once.
  if (pressed && !dragState) renderWaits = true;
  else renderFilters();
}

function onRelease() {
  pressed = false;
  // In a task of its own, so that the click's handlers run first.
  setTimeout(() => {
    if (renderWaits) renderFilters();
  }, 0);
}

/**
 * Brings the table in line with the settings. With the rules it already shows it is left alone: rebuilding it would
 * close an open menu and end a drag.
 */
export function showFilters() {
  addBtn.disabled = settings === null;
  testInput.disabled = settings === null;
  if (rendered !== null && sameRules(rendered, settings?.filters ?? null)) return;
  renderWhenReleased();
}

/** Re-render all filter rows from the current settings. */
export function renderFilters() {
  renderWaits = false;
  // An address that was left is committed; one that is being typed goes on in the new row.
  if (editing && document.activeElement !== editing.input) commitEdit();
  const typing = editing;
  editing = null;
  if (settings === null) draft = null;

  // The rebuild destroys the focused control with the rest of the table;
  // remember which rule + control held focus so it can be put back. A
  // focused inline edit input or dropdown option maps back to the control
  // that opened it. Captured before closeDropdown() removes a focused
  // option.
  const active = document.activeElement;
  let restoreId: string | undefined;
  let restoreControl: string | null = null;
  if (active instanceof HTMLElement && tbody.contains(active)) {
    restoreId = active.closest("tr")?.dataset.ruleId;
    if (active.closest(".filter-del")) {
      restoreControl = ".filter-del";
    } else if (active.closest(".editable-addr")) {
      restoreControl = ".filter-addr";
    } else {
      const field = (active.closest("td") as HTMLTableCellElement | null)?.dataset.field;
      restoreControl = field ? `td[data-field="${field}"] .cp` : null;
    }
  }

  cancelDrag();
  closeDropdown();
  tbody.innerHTML = "";
  rendered = settings && structuredClone(settings.filters);

  for (const { id, rule } of [{ id: null, rule: DEFAULT_RULE }, ...editableRules()]) {
    const isDefault = id === null;

    const tr = document.createElement("tr");
    if (isDefault) {
      tr.classList.add("no-drag");
    } else {
      tr.dataset.ruleId = id;
      showsSaving(tr, savingKey(id));
    }

    // Address cell ----------------------------------------------------------------------------------------------------
    const tdAddr = document.createElement("td");
    tdAddr.className = isDefault ? "" : "editable-addr";

    const divAddr = document.createElement("div");
    divAddr.className = "cp-addr";

    const handle = document.createElement("span");
    handle.className = "drag-handle";
    handle.textContent = "\u283F"; // ⠿ braille pattern dots-123456
    handle.setAttribute("aria-hidden", "true"); // decorative; drag is pointer-only
    divAddr.appendChild(handle);

    // The address is a button on editable rows (activation starts the
    // inline edit; startAddressEdit swaps exactly this node for the
    // input, so the button must be the .filter-addr node itself).
    const addrEl = document.createElement(isDefault ? "span" : "button");
    if (addrEl instanceof HTMLButtonElement) addrEl.type = "button";
    addrEl.className = "filter-addr";
    addrEl.textContent = rule.address;
    divAddr.appendChild(addrEl);

    tdAddr.appendChild(divAddr);
    tr.appendChild(tdAddr);

    // Matching cell ---------------------------------------------------------------------------------------------------
    const tdMatch = document.createElement("td");
    tdMatch.className = isDefault ? "" : "editable-cell";
    tdMatch.dataset.field = "matching";

    const divMatch = document.createElement(isDefault ? "div" : "button");
    divMatch.className = "cp";
    if (divMatch instanceof HTMLButtonElement) {
      divMatch.type = "button";
      divMatch.setAttribute("aria-haspopup", "listbox");
      divMatch.setAttribute("aria-expanded", "false");
      wireCellArrowOpen(divMatch, tdMatch);
    }

    const matchSpan = document.createElement("span");
    matchSpan.className = "filter-match";
    matchSpan.textContent = matchLabel(rule.matching);
    divMatch.appendChild(matchSpan);

    if (!isDefault) {
      const chev = document.createElement("span");
      chev.className = "chev";
      chev.textContent = "\u25BE";
      chev.setAttribute("aria-hidden", "true"); // decorative; keeps it out of the button's name
      divMatch.appendChild(chev);
    }

    tdMatch.appendChild(divMatch);
    tr.appendChild(tdMatch);

    // Action cell -----------------------------------------------------------------------------------------------------
    const tdAction = document.createElement("td");
    tdAction.className = `${isDefault ? "action-cell" : "action-cell editable-cell"} ${rule.action}`;
    tdAction.dataset.field = "action";

    const divAction = document.createElement(isDefault ? "div" : "button");
    divAction.className = "cp";
    divAction.textContent = actionLabel(rule.action);
    if (divAction instanceof HTMLButtonElement) {
      divAction.type = "button";
      divAction.setAttribute("aria-haspopup", "listbox");
      divAction.setAttribute("aria-expanded", "false");
      wireCellArrowOpen(divAction, tdAction);
    }

    if (!isDefault) {
      const chev = document.createElement("span");
      chev.className = "chev";
      chev.textContent = "\u25BE";
      chev.setAttribute("aria-hidden", "true"); // decorative; keeps it out of the button's name
      divAction.appendChild(chev);
    }

    tdAction.appendChild(divAction);
    tr.appendChild(tdAction);

    // Delete cell -----------------------------------------------------------------------------------------------------
    const tdDel = document.createElement("td");
    tdDel.className = "del-cell";

    if (!isDefault) {
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "filter-del";
      delBtn.textContent = "\u2715";
      delBtn.setAttribute("aria-label", rule.address ? `Delete rule for ${rule.address}` : "Delete rule");
      tdDel.appendChild(delBtn);
    } else {
      // Default wildcard rule — show a lock icon to indicate it cannot be deleted.
      // Inline monochrome SVG to match the UI icon style. Static literal (no
      // user input) so innerHTML is XSS-safe.
      const lockSpan = document.createElement("span");
      lockSpan.className = "filter-lock";
      lockSpan.title = "Default rule (cannot be deleted)";
      lockSpan.innerHTML =
        '<svg viewBox="0 0 16 16" width="11" height="11" fill="currentColor" fill-rule="evenodd" aria-hidden="true">' +
        '<path d="M8 1a3 3 0 0 0-3 3v3H4a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1V8a1 1 0 0 0-1-1h-1V4a3 3 0 0 0-3-3zM6 4a2 2 0 1 1 4 0v3H6V4z"/>' +
        "</svg>";
      tdDel.appendChild(lockSpan);
    }

    tr.appendChild(tdDel);
    tbody.appendChild(tr);
  }

  if (typing && rowOf(typing.id)) {
    openEditor(typing.id, typing.original, typing.input);
  } else if (restoreId !== undefined && restoreControl !== null) {
    // preventScroll: restoration preserves tab position invisibly — a
    // background re-render must not yank the viewport to the element.
    rowOf(restoreId)?.querySelector<HTMLElement>(restoreControl)?.focus({ preventScroll: true });
  }

  // Repaint invalid-filter badges from the cache: the table was rebuilt,
  // so the prior badge spans are gone.
  applyInvalidFilterBadges();

  // Re-evaluate test filtering after render (fire-and-forget; async).
  void evaluateTestFilter();
}

// In-place address editing ============================================================================================

/** Start inline editing of a rule's address. */
function startAddressEdit(id: string) {
  if (editing?.id === id) return;
  commitEditing();
  const rule = ruleOf(id);
  // The commit of another edit may have removed it.
  if (!rule) return;

  const input = document.createElement("input");
  input.className = "inline-input";
  input.type = "text";
  input.value = rule.rule.address;
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      finish(true);
    } else if (e.key === "Escape") {
      e.preventDefault();
      finish(false);
    }
  });
  input.addEventListener("blur", () => {
    // Deferred, so that if blur was triggered by a click on another
    // interactive element, the click handler runs first.
    setTimeout(() => {
      if (editing?.input === input && document.activeElement !== input) finish(true);
    }, 0);
  });
  openEditor(id, rule.rule.address, input);
  input.select();

  function finish(keep: boolean) {
    if (editing?.input !== input) return; // Already ended.
    // Decided BEFORE the re-render: only an edit ending with the input
    // still focused (Enter/Escape) may move focus afterwards — a commit
    // from clicking elsewhere must not.
    const shouldRefocus = document.activeElement === input;
    if (keep) commitEdit();
    else cancelEdit();
    if (shouldRefocus) {
      renderFilters();
      (rowOf(id)?.querySelector<HTMLElement>(".filter-addr") ?? addBtn).focus();
    } else {
      renderWhenReleased();
    }
  }
}

/** Puts `input` in the place of the rule's address, focused. */
function openEditor(id: string, original: string, input: HTMLInputElement) {
  const { selectionStart, selectionEnd } = input;
  rowOf(id)?.querySelector(".filter-addr")?.replaceWith(input);
  editing = { id, input, original };
  input.focus({ preventScroll: true });
  input.setSelectionRange(selectionStart, selectionEnd);
}

/** Ends the edit and stores the address, without re-rendering. An empty address takes the rule away. */
function commitEdit() {
  if (!editing) return;
  const { id, input, original } = editing;
  const address = input.value.trim();
  editing = null;
  if (draft?.id === id) {
    const added = draft;
    draft = null;
    if (!address || !settings) return;
    added.rule.address = address;
    settings.filters.push(added);
    sendRuleChange(id, { add_rule: structuredClone(added) });
    return;
  }
  const rule = ruleOf(id);
  if (!rule) return;
  if (!address) {
    removeRule(id);
  } else if (address !== original) {
    rule.rule.address = address;
    sendRuleChange(id, { set_rule_address: { id, value: address } });
  }
}

/** Ends the edit and leaves the address as it was, without re-rendering. */
function cancelEdit() {
  if (draft?.id === editing?.id) draft = null;
  editing = null;
}

/** Commits an active address edit and shows what an edit left to show. Rows may be replaced. */
function commitEditing() {
  if (!editing && !renderWaits) return;
  commitEdit();
  renderFilters();
}

// Inline dropdowns ====================================================================================================

/** Close the currently open dropdown. */
function closeDropdown() {
  if (openDropdown) {
    openDropdown._td?.querySelector(".cp")?.setAttribute("aria-expanded", "false");
    openDropdown.remove();
    openDropdown = null;
  }
}

/** Sets one field of a rule. A new rule carries it once it is stored. */
function setRuleField(id: string, field: "matching" | "action", value: string) {
  const stored = ruleOf(id);
  if (!stored) return;
  let change: SettingsChange;
  if (field === "matching") {
    stored.rule.matching = value as FilterRule["matching"];
    change = { set_rule_matching: { id, value: stored.rule.matching } };
  } else {
    stored.rule.action = value as FilterRule["action"];
    change = { set_rule_action: { id, value: stored.rule.action } };
  }
  if (stored !== draft) sendRuleChange(id, change);
}

/**
 * Toggle an inline dropdown for a matching or action cell.
 * @param {HTMLTableCellElement} clicked - The `.editable-cell` that was clicked.
 * @param {MouseEvent | null} click - The click, `null` for a key.
 */
function toggleDropdown(clicked: HTMLTableCellElement, click: MouseEvent | null) {
  const field = clicked.dataset.field as "matching" | "action";
  const id = clicked.closest("tr")!.dataset.ruleId!;
  commitEditing();
  const td = rowOf(id)?.querySelector<HTMLTableCellElement>(`td[data-field="${field}"]`);
  // The commit may have removed the rule.
  if (!td) return;

  // If this dropdown is already open on this cell, close it (toggle).
  if (openDropdown && openDropdown._td === td) {
    closeDropdown();
    return;
  }

  closeDropdown();

  const options = field === "matching" ? MATCH_TYPES : ACTION_TYPES;
  const currentValue = ruleOf(id)?.rule[field];

  const dropdown = document.createElement("div") as Dropdown;
  dropdown.className = "inline-dropdown open";
  dropdown.setAttribute("role", "listbox");
  dropdown.setAttribute("aria-label", field === "matching" ? "Matching" : "Action");
  dropdown._td = td; // Tag so we can detect toggle clicks.
  dropdown._openedBy = click;

  const cellBtn = td.querySelector<HTMLElement>(".cp");

  for (const opt of options) {
    const optBtn = document.createElement("button");
    optBtn.type = "button";
    optBtn.className = `inline-dropdown-opt${opt.value === currentValue ? " selected" : ""}`;
    optBtn.setAttribute("role", "option");
    optBtn.setAttribute("aria-selected", String(opt.value === currentValue));
    optBtn.tabIndex = -1;
    optBtn.textContent = opt.label;
    optBtn.dataset.value = opt.value;

    optBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      setRuleField(id, field, opt.value);
      closeDropdown();
      renderFilters();
      // The re-render rebuilt the row; keep keyboard users on the cell.
      rowOf(id)?.querySelector<HTMLElement>(`td[data-field="${field}"] .cp`)?.focus();
    });

    dropdown.appendChild(optBtn);
  }

  dropdown.addEventListener("keydown", (e) => {
    const opts = [...dropdown.querySelectorAll<HTMLElement>(".inline-dropdown-opt")];
    menuKeydown(e, opts, () => {
      closeDropdown();
      cellBtn?.focus();
    });
  });

  td.appendChild(dropdown);
  openDropdown = dropdown;
  cellBtn?.setAttribute("aria-expanded", "true");
  (
    dropdown.querySelector<HTMLElement>(".inline-dropdown-opt.selected") ??
    dropdown.querySelector<HTMLElement>(".inline-dropdown-opt")
  )?.focus();
}

/**
 * Let ArrowDown/ArrowUp on a closed cell button open its dropdown,
 * mirroring the settings dropdowns.
 */
function wireCellArrowOpen(btn: HTMLButtonElement, td: HTMLTableCellElement) {
  btn.addEventListener("keydown", (e) => {
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && openDropdown?._td !== td) {
      e.preventDefault();
      toggleDropdown(td, null);
    }
  });
}

// Drag reorder ========================================================================================================

interface DragState {
  row: HTMLTableRowElement;
  placeholder: HTMLTableRowElement;
  offsetY: number;
}

/** Active drag state, or null. */
let dragState: DragState | null = null;

/// Abandon an in-progress drag without applying a reorder. Called by
/// renderFilters() when changed settings rebuild the tbody mid-drag:
/// finishing the drag against detached rows would throw before listener
/// cleanup. The
/// lifted row's inline styles are not restored here — every caller wipes
/// the tbody immediately after, discarding the row.
function cancelDrag() {
  if (!dragState) return;
  dragState.placeholder.remove();
  document.removeEventListener("pointermove", onDragMove);
  document.removeEventListener("pointerup", onDragEnd);
  document.body.style.userSelect = "";
  dragState = null;
}

/**
 * Start dragging a row.
 * @param {PointerEvent} e - The pointerdown event on the drag handle.
 * @param {HTMLTableRowElement} row - The row being dragged.
 */
function startDrag(e: PointerEvent, row: HTMLTableRowElement) {
  e.preventDefault();
  closeDropdown();
  // Any open edit was already committed by onTbodyPointerDown, which
  // re-resolved `row` against the post-commit DOM.

  const rect = row.getBoundingClientRect();

  // Snapshot cell widths so the lifted row keeps its layout.
  const cells = row.querySelectorAll("td");
  const cellWidths = [];
  for (const cell of cells) {
    cellWidths.push(cell.getBoundingClientRect().width);
  }

  // Create placeholder.
  const placeholder = document.createElement("tr");
  placeholder.className = "drag-placeholder";
  placeholder.innerHTML = `<td colspan="4" style="height:${rect.height}px; border-bottom: 2px solid var(--accent); padding:0;"></td>`;

  // Insert placeholder where the row was.
  row.parentNode!.insertBefore(placeholder, row);

  // Lift the row.
  for (let i = 0; i < cells.length; i++) {
    cells[i].style.width = `${cellWidths[i]}px`;
  }
  row.style.position = "fixed";
  row.style.top = `${rect.top}px`;
  row.style.left = `${rect.left}px`;
  row.style.width = `${rect.width}px`;
  row.style.zIndex = "100";
  row.style.background = "var(--bg-elevated)";
  row.style.boxShadow = "0 4px 16px rgba(0,0,0,0.3)";
  row.style.pointerEvents = "none";
  row.style.transition = "none";

  // Move row to end of tbody so it renders on top.
  tbody.appendChild(row);

  dragState = {
    row,
    placeholder,
    offsetY: e.clientY - rect.top,
  };

  document.addEventListener("pointermove", onDragMove);
  document.addEventListener("pointerup", onDragEnd);
  // Prevent text selection during drag.
  document.body.style.userSelect = "none";
}

/** Handle pointer move during drag. */
function onDragMove(e: PointerEvent) {
  if (!dragState) return;

  const { row, placeholder, offsetY } = dragState;
  row.style.top = `${e.clientY - offsetY}px`;

  // Determine where the placeholder should go.
  const rows = Array.from(tbody.querySelectorAll("tr")).filter((r) => r !== row && r !== placeholder);

  // Snapshot positions BEFORE any DOM move.
  const beforePositions = new Map();
  for (const r of rows) {
    beforePositions.set(r, r.getBoundingClientRect().top);
  }

  // Find insertion point based on cursor Y vs. midpoints.
  let insertBefore = null;
  for (const r of rows) {
    const rect = r.getBoundingClientRect();
    const midY = rect.top + rect.height / 2;
    if (e.clientY < midY) {
      insertBefore = r;
      break;
    }
  }

  // The default rule is always first. Don't insert placeholder before it.
  const firstRow = rows[0];
  if (firstRow?.classList.contains("no-drag") && insertBefore === firstRow) {
    // Insert after the default rule instead.
    insertBefore = firstRow.nextElementSibling;
    if (insertBefore === placeholder) {
      insertBefore = placeholder.nextElementSibling;
    }
  }

  // Only move if the target position is different.
  const currentNext = placeholder.nextElementSibling;
  if (insertBefore !== currentNext) {
    // Move placeholder in the DOM.
    tbody.insertBefore(placeholder, insertBefore);
    // Re-append dragged row to keep it on top.
    tbody.appendChild(row);

    // Snapshot positions AFTER DOM move.
    const afterPositions = new Map();
    for (const r of rows) {
      afterPositions.set(r, r.getBoundingClientRect().top);
    }

    // FLIP animation: apply inverse transform then animate to 0.
    for (const r of rows) {
      const before = beforePositions.get(r);
      const after = afterPositions.get(r);
      if (before === undefined || after === undefined) continue;
      const delta = before - after;
      if (Math.abs(delta) < 1) continue;

      // Cancel any in-progress animation.
      r.style.transition = "none";
      r.style.transform = `translateY(${delta}px)`;

      // Force reflow then animate.
      r.offsetHeight; // eslint-disable-line no-unused-expressions
      r.style.transition = "transform 250ms ease";
      r.style.transform = "translateY(0)";
    }
  }
}

/** Handle pointer up to finish drag. */
function onDragEnd() {
  if (!dragState) return;

  const { row, placeholder } = dragState;

  // Insert the row where the placeholder is.
  tbody.insertBefore(row, placeholder);
  placeholder.remove();

  // Clean up all inline styles on the row.
  row.style.position = "";
  row.style.top = "";
  row.style.left = "";
  row.style.width = "";
  row.style.zIndex = "";
  row.style.background = "";
  row.style.boxShadow = "";
  row.style.pointerEvents = "";
  row.style.transition = "";
  for (const cell of row.querySelectorAll("td")) {
    cell.style.width = "";
  }

  // Clean up transforms on all rows.
  for (const r of tbody.querySelectorAll("tr")) {
    r.style.transition = "";
    r.style.transform = "";
  }

  moveRule(row.dataset.ruleId!, (row.nextElementSibling as HTMLTableRowElement | null)?.dataset.ruleId ?? null);

  document.removeEventListener("pointermove", onDragMove);
  document.removeEventListener("pointerup", onDragEnd);
  document.body.style.userSelect = "";

  dragState = null;

  renderFilters();
}

/** Puts the rule right before `before`, or last when that is null. */
function moveRule(id: string, before: string | null) {
  if (!settings) return;
  const from = settings.filters.findIndex((r) => r.id === id);
  if ((settings.filters[from + 1]?.id ?? null) === before) return; // Dropped where it was.
  const [moved] = settings.filters.splice(from, 1);
  const to = before === null ? settings.filters.length : settings.filters.findIndex((r) => r.id === before);
  settings.filters.splice(to, 0, moved);
  sendRuleChange(id, { move_rule: { id, before } });
}

// Add rule ============================================================================================================

/** Add a new empty filter rule and focus it for editing. It is stored once it has an address. */
function addRule() {
  if (!settings) return;
  commitEditing();
  draft = { id: crypto.randomUUID(), rule: { address: "", matching: "wildcard", action: "proxy" } };
  renderFilters();
  startAddressEdit(draft.id);
}

// Delete rule =========================================================================================================

/** Delete a filter rule. */
function deleteRule(id: string) {
  // The re-render destroys the focused delete button; remember whether
  // focus was inside the table so keyboard users stay in place.
  const hadFocusInTable = tbody.contains(document.activeElement);
  const position = editableRules().findIndex((r) => r.id === id);
  if (editing?.id === id) cancelEdit();
  if (draft?.id === id) draft = null;
  if (ruleOf(id)) removeRule(id);
  renderFilters();
  if (hadFocusInTable) {
    const dels = tbody.querySelectorAll<HTMLElement>(".filter-del");
    (dels[Math.min(position, dels.length - 1)] ?? addBtn).focus();
  }
}

// Test filtering ======================================================================================================

/// Latest-wins guard: evaluateTestFilter fires on every keystroke and from
/// renderFilters; a slow earlier response must not overwrite a newer one.
let testSeq = 0;

/**
 * Evaluate the test input against the filter rules via the bridge engine and
 * display the result. Async: the verdict comes from the `evaluate_filter`
 * command — the same compiled engine the live tunnel runs, so the preview
 * cannot diverge from what the tunnel will do.
 */
async function evaluateTestFilter() {
  if (!testInput || !testResult) return;
  const input = testInput.value.trim();

  // Bump the generation before the empty-input short-circuit so clearing the
  // box (or rendering it empty) supersedes any in-flight evaluation —
  // otherwise a slow response for a previous input could repopulate a box the
  // user just cleared.
  const seq = ++testSeq;

  if (!input || !settings) {
    testResult.innerHTML = "";
    return;
  }

  let result: FilterEvaluation;
  try {
    result = await invoke<FilterEvaluation>("evaluate_filter", {
      input,
      filters: settings.filters.map((r) => r.rule),
    });
  } catch (err) {
    if (seq !== testSeq) return; // superseded by a newer evaluation
    console.error("evaluate_filter failed:", err);
    testResult.textContent = "";
    const span = document.createElement("span");
    span.className = "match-rule";
    span.textContent = "Could not evaluate (see logs)";
    testResult.append(span);
    return;
  }
  if (seq !== testSeq) return; // superseded by a newer evaluation

  const { action, rule_index: ruleIndex, matched_address: matchedAddress } = result;

  // The rows are numbered from the default rule, which stands for "no rule matched".
  const inner = ruleIndex === null ? "matched default rule" : `matched rule #${ruleIndex + 2}: ${matchedAddress}`;

  testResult.textContent = "";
  const actionSpan = document.createElement("span");
  actionSpan.className = `match-${action}`;
  actionSpan.textContent = actionLabel(action);
  const ruleSpan = document.createElement("span");
  ruleSpan.className = "match-rule";
  ruleSpan.textContent = ` (${inner})`;
  testResult.append(actionSpan, ruleSpan);
}

// Event handling ======================================================================================================

/** Handle clicks on the tbody (delegated). */
function onTbodyClick(e: MouseEvent) {
  const target = e.target as HTMLElement | null;
  if (!target) return;

  // Delete button. closest() instead of an identity check so the button
  // can gain child nodes without breaking delegation.
  const delBtn = target.closest(".filter-del");
  if (delBtn) {
    deleteRule(delBtn.closest("tr")!.dataset.ruleId!);
    return;
  }

  // Editable address cell.
  const addrTd = target.closest(".editable-addr") as HTMLTableCellElement | null;
  if (addrTd) {
    startAddressEdit(addrTd.closest("tr")!.dataset.ruleId!);
    return;
  }

  // Editable cell (matching or action) — but not if it's a dropdown option
  // (those handle their own clicks).
  if (target.closest(".inline-dropdown")) return;

  const editableTd = target.closest(".editable-cell") as HTMLTableCellElement | null;
  if (editableTd) toggleDropdown(editableTd, e);
}

/** Handle pointerdown on the tbody (delegated) for drag. */
function onTbodyPointerDown(e: PointerEvent) {
  const handle = (e.target as HTMLElement | null)?.closest(".drag-handle");
  if (!handle) return;

  const id = handle.closest("tr")?.dataset.ruleId;
  if (id === undefined) return; // The default rule stays where it is.

  // Commit any open edit FIRST: it re-renders, and may take the rule away.
  commitEditing();
  const row = rowOf(id);
  if (row) startDrag(e, row);
}

/** Close dropdown when clicking outside. */
function onDocumentClick(e: MouseEvent) {
  // The handler of the click that opened the menu may have replaced the row, so the event tells it, not its target.
  if (!openDropdown || e === openDropdown._openedBy) return;
  // A click inside the menu is for its option handlers.
  if ((e.target as HTMLElement | null)?.closest(".inline-dropdown")) return;
  closeDropdown();
}

// Initialization ======================================================================================================

/**
 * Set up event listeners for the filters section. Called once from main.ts.
 */
export function initFilters() {
  tbody.addEventListener("click", onTbodyClick);
  tbody.addEventListener("pointerdown", onTbodyPointerDown);
  addBtn.addEventListener("click", addRule);
  testInput.addEventListener("input", evaluateTestFilter);
  document.addEventListener("click", onDocumentClick);
  // Before the handlers of what is pressed.
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (e.button === 0) pressed = true;
    },
    true,
  );
  // All the ways a press ends. A context menu and a window that loses the focus can keep the release from the page.
  for (const end of ["pointerup", "pointercancel", "contextmenu"]) document.addEventListener(end, onRelease);
  window.addEventListener("blur", onRelease);
}
