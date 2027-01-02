import { beforeEach, describe, expect, it, vi } from "vitest";
import * as filters from "./filters";
import * as servers from "./servers";
import * as sidebar from "./sidebar";
import * as snapshot from "./snapshot";
import * as toast from "./toast";

/// Records the interleaving of listen() registrations and invoke() calls
/// so the test can assert listeners are registered before the first
/// settings fetch (the point where the UI becomes interactive).
const callOrder: string[] = [];
const defaultInvokeImpl = (cmd: string, _args?: unknown): Promise<unknown> => {
  callOrder.push(`invoke:${cmd}`);
  if (cmd === "get_settings") return Promise.resolve({ kind: "none", notice: "" });
  if (cmd === "get_snapshot")
    return Promise.resolve({
      state: "stopped",
      seq: 0,
      breakdown: null,
      bridge_notice: null,
      bridge_answers: true,
      disconnect_lifts_block: false,
      may_still_run: false,
    });
  if (cmd === "get_proxy_status")
    return Promise.resolve({
      state: "stopped",
      seq: 0,
      uptime_secs: 0,
      breakdown: null,
      bridge_notice: null,
      bridge_answers: true,
      disconnect_lifts_block: false,
      may_still_run: false,
      invalid_filters: [],
      udp_proxy_available: null,
      folder_repair: null,
      ipv6_bypass_available: null,
    });
  if (cmd === "get_metrics")
    return Promise.resolve({ bytes_in: 0, bytes_out: 0, speed_in_bps: 0, speed_out_bps: 0, uptime_secs: 0 });
  if (cmd === "get_diagnostics") return Promise.resolve({});
  return Promise.resolve(null);
};
const invokeMock = vi.fn(defaultInvokeImpl);
const defaultListenImpl = (event: string, _handler?: unknown) => {
  callOrder.push(`listen:${event}`);
  return Promise.resolve(() => {});
};
const listenMock = vi.fn(defaultListenImpl);

/// A promise plus its resolver, so a test can await the exact event it cares
/// about (a specific invoke landing) instead of a fixed number of microtask
/// turns, which would silently start passing vacuously if the code under
/// test grew one more `await`.
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

/** Runs until no promise can make progress. */
const settled = () => new Promise<void>((resolve) => setImmediate(resolve));

vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: [string, unknown?]) => invokeMock(...a) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: (...a: [string, unknown]) => listenMock(...a) }));
vi.mock("@tauri-apps/plugin-log", () => ({
  attachConsole: vi.fn().mockResolvedValue(undefined),
  error: vi.fn().mockResolvedValue(undefined),
  warn: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("overlayscrollbars", () => ({ OverlayScrollbars: vi.fn() }));
vi.mock("flag-icons/css/flag-icons.min.css", () => ({}));
vi.mock("overlayscrollbars/overlayscrollbars.css", () => ({}));
vi.mock("./filters", () => ({
  initFilters: vi.fn(),
  showFilters: vi.fn(),
  setInvalidFilters: vi.fn(),
  filtersEpoch: vi.fn().mockReturnValue(0),
}));
// `./import-summary` is deliberately NOT mocked: it is pure, and the toast
// copy it produces is what the import tests below assert on.
vi.mock("./sections", () => ({ initSections: vi.fn() }));
vi.mock("./servers", () => ({
  clearImportZoneHighlight: vi.fn(),
  importFromDialog: vi.fn(),
  initServers: vi.fn(),
  renderServers: vi.fn(),
}));
vi.mock("./settings", () => ({ initSettings: vi.fn(), renderSettings: vi.fn(), showTheme: vi.fn() }));
vi.mock("./snapshot", () => ({ applySnapshot: vi.fn() }));
vi.mock("./sidebar", () => ({
  initSidebar: vi.fn(),
  updateDiagnostics: vi.fn(),
  passSecondOnGraph: vi.fn(),
  updateMetrics: vi.fn(),
  updatePublicIp: vi.fn().mockResolvedValue(undefined),
  startPublicIpAutoRefresh: vi.fn(),
  setCapabilityFlags: vi.fn(),
}));
vi.mock("./toast", () => ({ showToast: vi.fn() }));

beforeEach(() => {
  callOrder.length = 0;
  document.body.innerHTML = `<p id="settings-notice"></p>`;
  // Reset to the default implementation (a test may substitute its own)
  // and clear call logs so per-test assertions don't match a previous
  // test's invocations.
  invokeMock.mockReset();
  invokeMock.mockImplementation(defaultInvokeImpl);
  // Reset, not just clear: `mockClear` leaves a per-test `mockImplementation`
  // installed, so one test's stub would silently serve every later test.
  listenMock.mockReset();
  listenMock.mockImplementation(defaultListenImpl);
  // `vi.resetModules()` does not re-run a `vi.mock` factory, so a factory
  // mock's call history and implementation both outlive the test that set
  // them. `clearAllMocks` drops the history — without it an assertion as
  // loose as `toHaveBeenCalled()` can be satisfied by an earlier test — but
  // NOT the implementations, so every default a test may override is
  // re-installed below.
  vi.clearAllMocks();
  vi.mocked(toast.showToast).mockReturnValue(document.createElement("div"));
  vi.mocked(servers.importFromDialog).mockResolvedValue(undefined);
  vi.mocked(sidebar.updatePublicIp).mockResolvedValue(undefined);
  // init() starts real polling intervals; stub so they don't keep
  // firing in the worker after the test completes.
  vi.stubGlobal("setInterval", vi.fn());
  vi.resetModules();
});

/// Capture the handlers `setupEventListeners` registers, so a test can
/// deliver an event to the code under test the way Tauri would.
function captureListeners(): Record<string, (event: unknown) => Promise<void>> {
  const handlers: Record<string, (event: unknown) => Promise<void>> = {};
  listenMock.mockImplementation((event: string, handler?: unknown) => {
    callOrder.push(`listen:${event}`);
    handlers[event] = async (e: unknown) => {
      await (handler as (e: unknown) => unknown)(e);
    };
    return Promise.resolve(() => {});
  });
  return handlers;
}

describe("init ordering", () => {
  it("registers all event listeners before the first settings fetch", async () => {
    const { initDone } = await import("./main");
    await initDone; // init's own promise — deterministic rendezvous, no polling

    const firstFetch = callOrder.indexOf("invoke:get_settings");
    expect(firstFetch).toBeGreaterThan(-1);
    for (const ev of [
      "servers-imported",
      "tauri://drag-drop",
      "settings-changed",
      "theme-changed",
      "proxy-state-changed",
    ]) {
      const idx = callOrder.indexOf(`listen:${ev}`);
      expect(idx, `listener ${ev} must be registered before get_settings`).toBeGreaterThan(-1);
      expect(idx).toBeLessThan(firstFetch);
    }
  });

  it("starts the visibility-gated public-IP refresh during init", async () => {
    const sidebar = await import("./sidebar");
    // The mock persists across tests; clear prior tests' init calls so the
    // count reflects this init only.
    vi.mocked(sidebar.startPublicIpAutoRefresh).mockClear();
    const { initDone } = await import("./main");
    await initDone;
    expect(sidebar.startPublicIpAutoRefresh).toHaveBeenCalledTimes(1);
  });

  it("shows what the app says of the connection, from a poll as from an event", async () => {
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;
    await settled();
    const first = [expect.objectContaining({ seq: 0 })];
    expect(vi.mocked(snapshot.applySnapshot).mock.calls).toEqual([first, first]);
    const event = {
      seq: 1,
      state: "connected",
      bridge_notice: null,
      bridge_answers: true,
      breakdown: null,
      disconnect_lifts_block: false,
      may_still_run: false,
    };
    await handlers["proxy-state-changed"]({ payload: event });
    expect(snapshot.applySnapshot).toHaveBeenLastCalledWith(event);
  });

  it.each([
    ["connected", true],
    ["disconnect_failed", true],
    ["connecting", false],
    ["reconnecting", false],
    ["disconnecting", false],
    ["stopped", false],
    ["connect_failed", false],
  ])("warns of what a running connection cannot do: %s counts as one: %s", async (state, runs) => {
    invokeMock.mockImplementation(async (cmd: string, args?: unknown) => {
      const answer = await defaultInvokeImpl(cmd, args);
      return cmd === "get_proxy_status" ? { ...(answer as object), state } : answer;
    });
    const { initDone } = await import("./main");
    await initDone;
    await settled();
    expect(vi.mocked(sidebar.setCapabilityFlags).mock.calls).toEqual([[null, null, runs]]);
  });

  it("shows the notice of a repaired folder and the one of the settings, each in its place", async () => {
    document.body.innerHTML = '<p id="settings-notice" hidden></p><p id="folder-notice" hidden></p>';
    invokeMock.mockImplementation(async (cmd: string, args?: unknown) => {
      const answer = await defaultInvokeImpl(cmd, args);
      if (cmd === "get_settings") return { kind: "none", notice: "No settings yet." };
      return cmd === "get_proxy_status" ? { ...(answer as object), folder_repair: "permissions" } : answer;
    });
    const { initDone } = await import("./main");
    await initDone;
    await settled();

    const [ofTheSettings, ofTheFolder] = ["settings-notice", "folder-notice"].map((id) => document.getElementById(id)!);
    expect([ofTheSettings.hidden, ofTheFolder.hidden]).toEqual([false, false]);
    expect(ofTheSettings.textContent).toBe("No settings yet.");
    expect(ofTheFolder.textContent).toContain("Other accounts");
  });

  it("a listener registration failure fails init loudly", async () => {
    listenMock.mockImplementationOnce((event: string) => {
      callOrder.push(`listen:${event}`);
      return Promise.reject(new Error("capability missing"));
    });
    const { initDone } = await import("./main");

    // init reported the failure through the ui-ready handshake…
    await expect(initDone).resolves.toMatchObject({ ok: false });
    // …and never proceeded to the settings fetch.
    expect(callOrder).not.toContain("invoke:get_settings");
  });

  it("refreshes, summarizes and auto-tests when the backend reports an import", async () => {
    // The backend has already done the import; this listener is the
    // dashboard catching up with it.
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;
    const fetchesBefore = callOrder.filter((c) => c === "invoke:get_settings").length;

    await handlers["servers-imported"]({
      payload: { appended: ["a", "b"], failed: 0 },
    });

    expect(callOrder.filter((c) => c === "invoke:get_settings").length).toBe(fetchesBefore + 1);
    expect(toast.showToast).toHaveBeenCalledWith(expect.stringContaining("2 server(s)"), "success");
    // Both new servers get auto-tested, by id.
    const tested = invokeMock.mock.calls.filter(([cmd]) => cmd === "test_server").map(([, args]) => args);
    expect(tested).toEqual([{ entryId: "a" }, { entryId: "b" }]);
  });

  it("does not toast when every dropped file failed", async () => {
    // The user already acknowledged a blocking dialog per failure, so a
    // toast on top would be noise. The refresh still happens: a file that
    // failed late can have left persisted changes behind it.
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;

    await handlers["servers-imported"]({ payload: { appended: [], failed: 2 } });

    expect(toast.showToast).not.toHaveBeenCalled();
  });

  it("refreshes even when an import appended nothing", async () => {
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;
    const fetchesBefore = callOrder.filter((c) => c === "invoke:get_settings").length;

    await handlers["servers-imported"]({ payload: { appended: [], failed: 0 } });

    expect(callOrder.filter((c) => c === "invoke:get_settings").length).toBe(fetchesBefore + 1);
    // …and says so, rather than leaving the click looking ignored.
    expect(toast.showToast).toHaveBeenCalledWith(expect.stringContaining("No new servers"), "info");
  });

  it("names the failure count when an import only partly succeeded", async () => {
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;

    await handlers["servers-imported"]({ payload: { appended: ["a"], failed: 1 } });

    // The toast must not read as a clean run.
    expect(toast.showToast).toHaveBeenCalledWith(expect.stringContaining("1 file(s) failed"), "success");
  });

  it("hands dropped paths to the backend instead of importing them here", async () => {
    // One import pipeline: the drop path must not parse or dialog on its
    // own, or its failures would be reported differently from the picker's.
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;

    await handlers["tauri://drag-drop"]({ payload: { paths: ["/a.json", "/b.json"] } });

    expect(invokeMock).toHaveBeenCalledWith("import_dropped_files", { paths: ["/a.json", "/b.json"] });
    expect(servers.clearImportZoneHighlight).toHaveBeenCalledTimes(1);
  });

  it("ignores an empty drop", async () => {
    const handlers = captureListeners();
    const { initDone } = await import("./main");
    await initDone;

    await handlers["tauri://drag-drop"]({ payload: { paths: [] } });

    expect(invokeMock).not.toHaveBeenCalledWith("import_dropped_files", expect.anything());
  });

  it("surfaces a drop that the backend could not accept", async () => {
    // The invoke is fire-and-forget, so without this the rejection would
    // only reach the console relay.
    const handlers = captureListeners();
    const toasted = deferred();
    invokeMock.mockImplementation((cmd: string, args?: unknown) => {
      if (cmd === "import_dropped_files") return Promise.reject(new Error("ipc gone"));
      return defaultInvokeImpl(cmd, args);
    });
    vi.mocked(toast.showToast).mockImplementationOnce(() => {
      toasted.resolve();
      return document.createElement("div");
    });
    const { initDone } = await import("./main");
    await initDone;

    await handlers["tauri://drag-drop"]({ payload: { paths: ["/a.json"] } });
    // Wait on the toast itself, not on a guessed number of microtask turns.
    await toasted.promise;

    expect(toast.showToast).toHaveBeenCalledWith(expect.stringContaining("ipc gone"), "error");
  });

  it("publishes the ui-ready bridge on the document that ran init", async () => {
    const { initDone } = await import("./main");

    // The webdriver readiness gate's only entry point. It must resolve off
    // THIS document's init, so a reload cannot serve a stale result.
    expect(typeof window.__holeUiReady).toBe("function");
    await expect(window.__holeUiReady!()).resolves.toEqual(await initDone);
  });
});

describe("the tests after an import", () => {
  it("say why a result was not kept, once for each reason", async () => {
    const reasons: Record<string, string> = { a: "no service", b: "no service", d: "not saved" };
    invokeMock.mockImplementation((cmd: string, args?: unknown) => {
      if (cmd !== "test_server") return defaultInvokeImpl(cmd, args);
      const reason = reasons[(args as { entryId: string }).entryId];
      return reason === undefined ? Promise.resolve({ kind: "reachable" }) : Promise.reject(reason);
    });
    const { initDone, runTestsBounded } = await import("./main");
    await initDone;

    await runTestsBounded(["a", "b", "c", "d"], 1);

    expect(vi.mocked(toast.showToast).mock.calls).toEqual([
      ["Server test failed: no service", "error"],
      ["Server test failed: not saved", "error"],
    ]);
  });
});
