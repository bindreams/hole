// Hole Dashboard — main entry point.
//
// State management, Tauri IPC integration, polling setup, and event listeners.

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { error as logError, warn as logWarn } from "@tauri-apps/plugin-log";
import "flag-icons/css/flag-icons.min.css";
import { OverlayScrollbars } from "overlayscrollbars";
import "overlayscrollbars/overlayscrollbars.css";
import { isSettled } from "./connection-state";
import { initFilters, setInvalidFilters, showFilters } from "./filters";
import { setFolderRepair } from "./folder-notice";
import { postImportSummary } from "./import-summary";
import { initSections } from "./sections";
import { clearImportZoneHighlight, initServers, renderServers } from "./servers";
import { initSettings, renderSettings, showTheme } from "./settings";
import { onSettingsReplaced, refreshSettings, settings, settingsNotice } from "./settings-change";
import {
  applyProxyStateObservation,
  initSidebar,
  setCapabilityFlags,
  startPublicIpAutoRefresh,
  updateDiagnostics,
  updateMetrics,
  updateProxyStatus,
  updatePublicIp,
} from "./sidebar";
import { showToast } from "./toast";
import type { BridgeConnection, DiagnosticsData, ImportOutcome, Metrics, ProxyStatus } from "./types";

/// Maximum number of concurrent server tests during bulk auto-test (e.g.
/// after a JSON import). Many concurrent plugin processes cost non-trivial
/// RAM and look like a port scan from one IP to commercial SS providers.
export const TEST_CONCURRENCY = 5;

// Settings ============================================================================================================

/** Brings every part of the dashboard in line with the settings. */
function renderAll() {
  const notice = document.getElementById("settings-notice")!;
  notice.hidden = settingsNotice === null;
  notice.textContent = settingsNotice;
  renderServers();
  showFilters();
  renderSettings();
  // Two of the dots show the selected server's last test.
  updateDiagnostics();
}

/**
 * Whether the app is registered to start at OS login. The OS is the source of
 * truth — the dashboard reads this live. Rejects on
 * failure so the caller can surface it.
 */
export async function getAutostart(): Promise<boolean> {
  return await invoke<boolean>("get_autostart");
}

/**
 * Set OS start-at-login; resolves to the resulting live state. Rejects with the
 * backend's PII-free message so the caller can revert and toast.
 */
export async function setAutostart(enabled: boolean): Promise<boolean> {
  return await invoke<boolean>("set_autostart", { enabled });
}

// Polling =============================================================================================================

/** Poll proxy status. */
async function pollProxyStatus() {
  try {
    const status = await invoke<ProxyStatus>("get_proxy_status");
    const result = updateProxyStatus(status);
    // The poll only reconciles state when the bridge disagrees with the
    // UI (e.g. an external disconnect).
    if (result.changed && isSettled(result.state)) {
      updatePublicIp();
    }
    setInvalidFilters(status.invalid_filters);
    setCapabilityFlags(status.udp_proxy_available, status.ipv6_bypass_available, status.state === "connected");
    setFolderRepair(status.folder_repair);
  } catch (err) {
    console.error("get_proxy_status failed:", err);
  }
}

/** Poll metrics; scheduled by `init`. */
async function pollMetrics() {
  try {
    const metrics = await invoke<Metrics>("get_metrics");
    updateMetrics(metrics);
  } catch (err) {
    console.error("get_metrics failed:", err);
  }
}

/** Poll diagnostics; scheduled by `init`. */
async function pollDiagnostics() {
  try {
    const data = await invoke<DiagnosticsData>("get_diagnostics");
    updateDiagnostics(data);
  } catch (err) {
    console.error("get_diagnostics failed:", err);
  }
}

// Bounded-concurrency auto-test =======================================================================================

/// Run `test_server` for each ID, capping in-flight calls at `maxInFlight`.
/// Each completion is fire-and-forget from the caller's perspective; the
/// `settings-changed` listener shows the result. A result that was not kept is
/// toasted, once for each reason: one cause fails every test alike.
export async function runTestsBounded(ids: string[], maxInFlight: number) {
  let i = 0;
  const told = new Set<string>();
  const workers = Array.from({ length: Math.min(maxInFlight, ids.length) }, async () => {
    while (i < ids.length) {
      const myIdx = i++;
      const id = ids[myIdx];
      try {
        await invoke("test_server", { entryId: id });
      } catch (err) {
        console.error(`auto-test failed for ${id}:`, err);
        const reason = `${err}`;
        if (!told.has(reason)) {
          told.add(reason);
          showToast(`Server test failed: ${reason}`, "error");
        }
      }
    }
  });
  await Promise.all(workers);
}

// Event listeners =====================================================================================================

function setupEventListeners(): Promise<unknown> {
  // Any import that changed something, from any entry point: File > Import,
  // the import zone, and drag-drop all land here. The bridge already keeps
  // the servers, and a dialog was shown for each failed file.
  const importedReady = listen<ImportOutcome>("servers-imported", async (event) => {
    const { appended, failed } = event.payload;
    await refreshSettings();
    if (appended.length > 0) {
      // Auto-test the newly imported servers in parallel (bounded).
      // Fire and forget — the settings-changed listener handles repaint.
      runTestsBounded(appended, TEST_CONCURRENCY);
    }
    // Failures already got their own blocking dialogs; the summary covers
    // the success/info outcomes, and names any failure count so it can't
    // claim a clean run that wasn't.
    const summary = postImportSummary(appended.length, failed);
    if (summary !== null) showToast(summary.message, summary.kind);
  });

  // WebView2 (Windows) shows the OS "forbidden" cursor on file drags
  // unless JS calls `preventDefault()` on the `dragover` event — even
  // though Tauri's native drop handler is what actually delivers the
  // file paths via `tauri://drag-drop`. Without these two lines, the
  // user gets a red-crossed-circle cursor and the drop is rejected at
  // the OS layer before Tauri sees it. The handlers are window-scoped
  // because Tauri's drop handler is also window-scoped.
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  // Drag-and-drop file import. The paths go straight to the backend, which
  // owns the import and its per-file error dialogs and answers with
  // `servers-imported` above.
  const dropReady = listen<{ paths?: string[] }>("tauri://drag-drop", (event) => {
    // A successful drop may not fire `dragleave` on the import zone —
    // remove the visual highlight unconditionally before processing
    // (the no-op case where the zone wasn't highlighted is harmless).
    clearImportZoneHighlight();
    const paths = event.payload?.paths ?? [];
    if (paths.length === 0) return;
    invoke("import_dropped_files", { paths }).catch((err) => {
      console.error("import_dropped_files failed:", err);
      showToast(`Import failed: ${err}`, "error");
    });
  });

  // The settings changed: here, by another account, or by a test or a connect
  // that recorded its result.
  const settingsReady = listen("settings-changed", refreshSettings);

  // A theme was stored, which may have been picked in a dashboard that is closed by now.
  const themeReady = listen("theme-changed", showTheme);

  // Tray- or backend-initiated proxy state changes reach the power
  // button immediately instead of waiting for the next poll. Routed
  // through the same seq-monotone, IDLE-guarded application as the poll.
  const proxyStateReady = listen<{
    seq: number;
    state: BridgeConnection;
    error: string | null;
    bridge_notice: string | null;
    block_in_force: boolean;
    released_at: number;
    own_disconnect: boolean;
  }>("proxy-state-changed", (event) => {
    // Pass `error` so a death observed first (or only) via the event still
    // surfaces the exactly-once toast — the tray reconciler can be the poller
    // that commits the death.
    const result = applyProxyStateObservation(
      event.payload.seq,
      event.payload.state,
      event.payload.error,
      event.payload.bridge_notice,
      event.payload.block_in_force,
      event.payload.released_at,
      event.payload.own_disconnect,
    );
    if (result.changed && isSettled(result.state)) {
      updatePublicIp();
    }
    // What is said about missing settings depends on the bridge's state.
    if (settings === null) void refreshSettings();
  });

  // Joined so init() can await registration before the UI becomes
  // interactive — an emit landing before listen() resolves is silently
  // lost. Rejection is deliberately fatal to init: a dashboard without
  // its listeners is broken in exactly the silent way this guards.
  return Promise.all([importedReady, dropReady, settingsReady, themeReady, proxyStateReady]);
}

// Initialization ======================================================================================================

/// Format a single console-argument for the relay: include the stack on
/// Errors so `gui.log` keeps the diagnostic; plain `String(a)` for everything
/// else (matches console's own toString behavior for non-Error args).
function formatRelayArg(a: unknown): string {
  return a instanceof Error ? `${a.message}\n${a.stack ?? ""}` : String(a);
}

/// Forward JS `console.error` / `console.warn` calls through
/// `@tauri-apps/plugin-log` so they land in `gui.log`. Toast presentation is
/// per-call-site (deliberate, contextual messages); this relay is log-only.
///
/// Reentrancy guard: a throwing `logError` / `logWarn` would re-enter the
/// relay and recurse. `inRelay` short-circuits the recursion; failures
/// surface via the original (unpatched) `console.error` so a misconfigured
/// plugin-log capability is loud rather than silent.
function installConsoleRelay() {
  let inRelay = false;
  const origError = console.error.bind(console);
  console.error = (...args: unknown[]) => {
    origError(...args);
    if (inRelay) return;
    inRelay = true;
    try {
      void logError(args.map(formatRelayArg).join(" ")).catch((e) => {
        origError("console.error relay failed:", e);
      });
    } finally {
      inRelay = false;
    }
  };
  const origWarn = console.warn.bind(console);
  console.warn = (...args: unknown[]) => {
    origWarn(...args);
    if (inRelay) return;
    inRelay = true;
    try {
      void logWarn(args.map(formatRelayArg).join(" ")).catch((e) => {
        // Use origError, not origWarn — a relay failure is an Error.
        origError("console.warn relay failed:", e);
      });
    } finally {
      inRelay = false;
    }
  };
}

async function init() {
  // Install the JS→Rust console relay BEFORE anything else so the
  // subsequent `console.error` / `console.warn` calls in this `init`
  // (and the window-level error / unhandledrejection handlers) end up in
  // `gui.log`. The relay only logs; it does NOT toast. Toast presentation
  // is per-call-site so blanket capture doesn't flood the UI.
  installConsoleRelay();

  let result: { ok: boolean; error: string | null };
  try {
    // Rust→JS console mirroring is deliberately absent: main.rs registers
    // tauri-plugin-log with .skip_logger(), which never constructs the
    // Webview target that emits log://log events — attachConsole() would
    // resolve and then receive nothing. Backend logs live in gui.log.

    window.addEventListener("error", (e) => {
      console.error(`window.error: ${e.message} at ${e.filename}:${e.lineno}:${e.colno}`);
    });
    window.addEventListener("unhandledrejection", (e) => {
      const reason = e.reason instanceof Error ? `${e.reason.message}\n${e.reason.stack ?? ""}` : String(e.reason);
      console.error(`unhandledrejection: ${reason}`);
    });

    // Initialize UI modules.
    initSections();
    initServers();
    initFilters();
    initSettings();
    initSidebar();
    onSettingsReplaced(renderAll);

    // Register Rust→JS event listeners BEFORE the first paint-driving
    // fetches: the drop target is live from the first frame, and an emit
    // before listen() resolves is dropped with no error.
    await setupEventListeners();

    // Replace native scrollbars with fade-in/out overlay scrollbars.
    const main = document.querySelector<HTMLElement>(".main");
    if (main) {
      OverlayScrollbars(main, {
        scrollbars: { theme: "os-theme-hole", autoHide: "scroll", autoHideDelay: 800 },
      });
    }
    const sbContent = document.querySelector<HTMLElement>(".sb-content");
    if (sbContent) {
      OverlayScrollbars(sbContent, {
        scrollbars: { theme: "os-theme-hole", autoHide: "scroll", autoHideDelay: 800 },
      });
    }

    await Promise.all([refreshSettings(), showTheme()]);

    // Initial data fetches (all in parallel).
    await Promise.allSettled([pollProxyStatus(), pollMetrics(), pollDiagnostics(), updatePublicIp()]);

    // Start polling intervals.
    setInterval(pollProxyStatus, 5000);
    setInterval(pollMetrics, 1000);
    setInterval(pollDiagnostics, 5000);
    // Public IP refreshes while the dashboard is visible, paused when
    // minimized/hidden to the tray.
    startPublicIpAutoRefresh();

    result = { ok: true, error: null };
  } catch (err) {
    const msg = err instanceof Error ? `${err.message}\n${err.stack ?? ""}` : String(err);
    // `console.error` routes to gui.log via the relay installed above.
    console.error(`init failed: ${msg}`);
    result = { ok: false, error: msg };
    // Toast may not be ready if init failed in its first two lines (before
    // the OverlayScrollbars/load steps). There is deliberately no modal
    // fallback: `alert()` parks the WebView2 JS event loop, and the
    // readiness handshake this failure has to travel through is in-page.
    try {
      showToast(`Dashboard failed to initialize: ${msg}`, "error", 30_000);
    } catch (toastErr) {
      console.error(`failed to show the init-failure toast: ${toastErr}`);
    }
  }

  return result;
}

// init() never rejects — its body is fully try/caught — so awaiting this is
// a plain rendezvous on startup completion, success or failure.
export const initDone = init();

// Test seam: the webdriver readiness gate awaits this to park until `init()`
// has settled in THIS document. Resolving off `initDone` (rather than a
// backend latch) keeps the answer document-scoped: a reload cannot hand the
// harness the previous document's result. `withGlobalTauri: false` strips
// `window.__TAURI__` from injected scripts, so this typed global is the
// documented entry point. See tests/webdriver/ui-ready.ts.
declare global {
  interface Window {
    __holeUiReady?: () => Promise<{ ok: boolean; error: string | null }>;
  }
}
window.__holeUiReady = () => initDone;
