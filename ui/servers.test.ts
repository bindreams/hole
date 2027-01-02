import { beforeEach, describe, expect, it, vi } from "vitest";
import { LATENCY_VALIDATED_ON_CONNECT } from "./generated";
import type { Server, SettingsChange } from "./types";

interface Shown {
  servers: Server[];
  selected_server: string | null;
}
const bridge = {
  settings: null as Shown | null,
  sendChange: vi.fn<(change: SettingsChange, key: string) => Promise<void>>(),
  refreshSettings: vi.fn<() => Promise<void>>(),
};
const updateDiagnostics = vi.fn();
const invokeMock = vi.fn<(...args: unknown[]) => Promise<unknown>>();

vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invokeMock(...args) }));
vi.mock("./settings-change", () => ({
  get settings() {
    return bridge.settings;
  },
  sendChange: (change: SettingsChange, key: string) => bridge.sendChange(change, key),
  refreshSettings: () => bridge.refreshSettings(),
  showsSaving: () => {},
}));
vi.mock("./sidebar", () => ({ updateDiagnostics: (...args: unknown[]) => updateDiagnostics(...args) }));
const showToastMock = vi.fn();
vi.mock("./toast", () => ({ showToast: (...args: unknown[]) => showToastMock(...args) }));

function server(id: string, name: string): Server {
  return {
    id,
    name,
    server: `${id}.example.com`,
    server_port: 8388,
    method: "aes-256-gcm",
    has_password: true,
    plugin: null,
    plugin_opts: null,
    validation: null,
  };
}

beforeEach(() => {
  bridge.sendChange.mockReset();
  bridge.sendChange.mockResolvedValue(undefined);
  bridge.refreshSettings.mockReset();
  bridge.refreshSettings.mockResolvedValue(undefined);
  updateDiagnostics.mockClear();
  invokeMock.mockReset();
  invokeMock.mockResolvedValue(undefined);
  showToastMock.mockReset();
  bridge.settings = {
    servers: [server("a", "Alpha"), server("b", "Beta"), server("c", "Gamma")],
    selected_server: "a",
  };
  document.body.innerHTML = `
    <div class="server-list" id="server-list"></div>
    <button type="button" class="add-zone" id="import-zone">+ Import servers from file</button>
  `;
  vi.resetModules();
});

describe("server delete control", () => {
  it("is a button with an accessible name", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    const dels = document.querySelectorAll(".srv-del");
    expect(dels).toHaveLength(3);
    expect(dels[0].tagName).toBe("BUTTON");
    expect((dels[0] as HTMLButtonElement).type).toBe("button");
    expect(dels[0].getAttribute("aria-label")).toBe("Delete Alpha");
  });

  it("sits after the Test button in the card's tab order", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    const card = document.querySelector(".srv")!;
    const test = card.querySelector(".srv-test")!;
    const del = card.querySelector(".srv-del")!;
    // DOM order is tab order (no positive tabindex anywhere).
    expect(test.compareDocumentPosition(del) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("deletes without triggering card selection", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    const dels = document.querySelectorAll<HTMLElement>(".srv-del");
    dels[1].click(); // delete Beta (not selected)
    expect(bridge.settings!.servers.map((s) => s.id)).toEqual(["a", "c"]);
    expect(bridge.settings!.selected_server).toBe("a");
    // selectServer calls updateDiagnostics; deletion must not.
    expect(updateDiagnostics).not.toHaveBeenCalled();
  });

  it("moves focus to the delete button at the same position after deletion", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    const dels = document.querySelectorAll<HTMLElement>(".srv-del");
    dels[0].focus();
    dels[0].click();
    const after = document.querySelectorAll<HTMLElement>(".srv-del");
    expect(after).toHaveLength(2);
    expect(document.activeElement).toBe(after[0]);
    expect(after[0].getAttribute("aria-label")).toBe("Delete Beta");
  });

  it("falls back to the import zone when the last server is deleted", async () => {
    bridge.settings!.servers = [server("a", "Alpha")];
    const { renderServers } = await import("./servers");
    renderServers();
    const del = document.querySelector<HTMLElement>(".srv-del")!;
    del.focus();
    del.click();
    expect(document.activeElement).toBe(document.getElementById("import-zone"));
  });

  it("does not steal focus when deletion happens with focus elsewhere", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    const outside = document.getElementById("import-zone")!;
    outside.focus();
    document.querySelectorAll<HTMLElement>(".srv-del")[1].click();
    expect(document.activeElement).toBe(outside);
  });

  it("optimistically moves selection when the selected server is deleted", async () => {
    // Fixture: "a" (Alpha) is selected; servers are [a, b, c].
    const { renderServers } = await import("./servers");
    renderServers();
    document.querySelectorAll<HTMLElement>(".srv-del")[0].click(); // delete the selected "a"
    // As the bridge does once it has the change.
    expect(bridge.settings!.selected_server).toBe("b");
    expect(bridge.sendChange.mock.calls.map(([change]) => change)).toEqual([{ delete_server: { id: "a" } }]);
  });
});

describe("server test button focus", () => {
  // Disabling the focused button drops focus to <body> in real browsers
  // (HTML focus-fixup rule). jsdom implements neither that nor blur() on a
  // disabled element, so the tests emulate the drop by parking focus on a
  // temporary input and removing it (removal does reset focus to <body>).
  function emulateFocusFixupDrop() {
    const park = document.createElement("input");
    document.body.appendChild(park);
    park.focus();
    park.remove();
    expect(document.activeElement).toBe(document.body);
  }

  function pendingTest(): (v: unknown) => void {
    let resolve!: (v: unknown) => void;
    invokeMock.mockReturnValue(
      new Promise((r) => {
        resolve = r;
      }),
    );
    return resolve;
  }

  it("returns focus to the Test button when the focus-fixup dropped it to body", async () => {
    const resolveTest = pendingTest();
    const { renderServers } = await import("./servers");
    renderServers();
    const btn = document.querySelectorAll<HTMLElement>(".srv-test")[1];
    btn.focus();
    btn.click();
    emulateFocusFixupDrop();
    resolveTest(undefined);
    await Promise.resolve();
    await Promise.resolve();
    expect(document.activeElement).toBe(document.querySelectorAll<HTMLElement>(".srv-test")[1]);
  });

  it("refocuses the rebuilt Test button when the list re-renders mid-test", async () => {
    const resolveTest = pendingTest();
    const { renderServers } = await import("./servers");
    renderServers();
    const btn = document.querySelectorAll<HTMLElement>(".srv-test")[1];
    btn.focus();
    btn.click();
    emulateFocusFixupDrop();
    renderServers(); // the re-render with the result destroys the old button
    resolveTest(undefined);
    await Promise.resolve();
    await Promise.resolve();
    expect(document.activeElement).toBe(document.querySelectorAll<HTMLElement>(".srv-test")[1]);
  });

  it("does not steal focus if the user moved on during the test", async () => {
    const resolveTest = pendingTest();
    const { renderServers } = await import("./servers");
    renderServers();
    const btn = document.querySelectorAll<HTMLElement>(".srv-test")[1];
    btn.focus();
    btn.click();
    const elsewhere = document.getElementById("import-zone")!;
    elsewhere.focus();
    resolveTest(undefined);
    await Promise.resolve();
    await Promise.resolve();
    expect(document.activeElement).toBe(elsewhere);
  });
});

describe("external re-renders", () => {
  // Changed settings rebuild the list at any moment (e.g. a background
  // server test finishing); the focused control must survive the rebuild.
  it("keeps focus on the same server's Test button across a re-render", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    document.querySelectorAll<HTMLElement>(".srv-test")[1].focus();
    renderServers();
    expect(document.activeElement).toBe(document.querySelectorAll<HTMLElement>(".srv-test")[1]);
  });

  it("keeps focus on the same server's delete button across a re-render", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    document.querySelectorAll<HTMLElement>(".srv-del")[2].focus();
    renderServers();
    expect(document.activeElement).toBe(document.querySelectorAll<HTMLElement>(".srv-del")[2]);
  });

  it("does not touch focus when it is outside the list", async () => {
    const { renderServers } = await import("./servers");
    renderServers();
    const outside = document.getElementById("import-zone")!;
    outside.focus();
    renderServers();
    expect(document.activeElement).toBe(outside);
  });
});

// In-flight test repaint and failure handling.
describe("a list that shows the settings already", () => {
  const show = async () => (await import("./servers")).renderServers();
  const list = () => [...document.querySelectorAll<HTMLElement>(".srv")];

  it("is left alone", async () => {
    await show();
    const before = list();
    bridge.settings = structuredClone(bridge.settings);
    await show();
    expect(before.map((card) => card.isConnected)).toEqual([true, true, true]);
  });

  it("still says how long ago a test was", async () => {
    const tested = Date.parse("2026-01-01T00:00:00Z");
    const now = vi.spyOn(Date, "now").mockReturnValue(tested);
    bridge.settings!.servers[0].validation = {
      tested_at: new Date(tested).toISOString(),
      outcome: { kind: "tcp_refused" },
    };
    await show();
    now.mockReturnValue(tested + 3 * 3600 * 1000);
    await show();
    expect(list()[0].querySelector<HTMLElement>(".srv-status")!.title).toContain("3 hours ago");
    now.mockRestore();
  });

  it("is brought up to date by a server, a selection or a test result that changed", async () => {
    await show();
    bridge.settings = structuredClone(bridge.settings)!;
    bridge.settings.selected_server = "b";
    await show();
    expect(list().map((card) => card.classList.contains("active"))).toEqual([false, true, false]);
    bridge.settings.servers[2].validation = {
      tested_at: "2026-01-01T00:00:00Z",
      outcome: { kind: "reachable", latency_ms: 5 },
    };
    await show();
    expect(list()[2].querySelector(".srv-status")!.className).toContain("ok");
    bridge.settings.servers.pop();
    await show();
    expect(list()).toHaveLength(2);
  });
});

describe("server test failure handling", () => {
  function pendingRejectableTest(): (reason: unknown) => void {
    let reject!: (reason: unknown) => void;
    invokeMock.mockReturnValueOnce(
      new Promise((_, r) => {
        reject = r;
      }),
    );
    return reject;
  }

  it("resets the dot and toasts when test_server rejects", async () => {
    const rejectTest = pendingRejectableTest();
    const { renderServers } = await import("./servers");
    renderServers();

    const btn = document.querySelector<HTMLButtonElement>(".srv-test")!;
    btn.click();
    await Promise.resolve();
    // In flight: dot pulses, button disabled.
    expect(document.querySelector(".srv-status")!.className).toContain("testing");
    expect(btn.disabled).toBe(true);

    rejectTest("bridge unreachable");
    await Promise.resolve();
    await Promise.resolve();

    // Dot restored from persisted state (null validation -> untested), error surfaced.
    expect(document.querySelector(".srv-status")!.className).toContain("untested");
    expect(document.querySelector(".srv-status")!.className).not.toContain("testing");
    expect(document.querySelector<HTMLButtonElement>(".srv-test")!.disabled).toBe(false);
    expect(showToastMock).toHaveBeenCalledWith(expect.stringContaining("bridge unreachable"), "error");
  });

  it("a test settling after the settings are gone does not throw", async () => {
    const rejectTest = pendingRejectableTest();
    const { renderServers } = await import("./servers");
    renderServers();
    document.querySelector<HTMLButtonElement>(".srv-test")!.click();
    await Promise.resolve();

    // The account is refused while the card is still live.
    bridge.settings = null;
    rejectTest("bridge unreachable");
    await Promise.resolve();
    await Promise.resolve();

    // The finally repaint falls back to "untested" instead of throwing.
    expect(document.querySelector(".srv-status")!.className).toContain("untested");
    expect(showToastMock).toHaveBeenCalledWith(expect.stringContaining("bridge unreachable"), "error");
  });

  it("a test settling after its server was removed is a no-op repaint", async () => {
    const rejectTest = pendingRejectableTest();
    const { renderServers } = await import("./servers");
    renderServers();
    document.querySelector<HTMLButtonElement>(".srv-test")!.click();
    await Promise.resolve();

    // Server deleted + re-render while the test is in flight.
    bridge.settings!.servers = [];
    renderServers();

    rejectTest("bridge unreachable");
    await Promise.resolve();
    await Promise.resolve();

    // No card to repaint — must not throw; the error still surfaces.
    expect(showToastMock).toHaveBeenCalledWith(expect.stringContaining("bridge unreachable"), "error");
  });

  it("re-render during an in-flight test repaints the testing state", async () => {
    invokeMock.mockReturnValueOnce(new Promise(() => {}));
    const { renderServers } = await import("./servers");
    renderServers();
    document.querySelector<HTMLButtonElement>(".srv-test")!.click();
    await Promise.resolve();

    renderServers(); // e.g. another server's result landed

    expect(document.querySelector(".srv-status")!.className).toContain("testing");
    expect(document.querySelector<HTMLButtonElement>(".srv-test")!.disabled).toBe(true);
  });
});

describe("userMessageFor", () => {
  it("maps network_blocked to a censorship-aware message", async () => {
    const { userMessageFor } = await import("./servers");
    expect(userMessageFor({ kind: "network_blocked" })).toMatch(/firewall or censorship/);
  });

  it("says what to do about resolvers that all need IPv6", async () => {
    const { userMessageFor } = await import("./servers");
    expect(userMessageFor({ kind: "only_ipv6_resolvers" })).toMatch(/add an IPv4 address to Resolver IPs/);
  });

  it("distinguishes the validated-on-connect sentinel from a measured latency", async () => {
    const { userMessageFor } = await import("./servers");
    // Use the real constant so a sentinel change can't spuriously fail.
    expect(userMessageFor({ kind: "reachable", latency_ms: LATENCY_VALIDATED_ON_CONNECT })).toBe(
      "Validated by a recent successful connect.",
    );
    expect(userMessageFor({ kind: "reachable", latency_ms: LATENCY_VALIDATED_ON_CONNECT + 1 })).toMatch(/Round-trip/);
  });
});

describe("importFromDialog", () => {
  it("asks the backend to open the picker rather than opening one itself", async () => {
    // The picker, the import and the failure dialogs all live in Rust so
    // that this and File > Import are one path — see import_dialog.rs.
    const { importFromDialog } = await import("./servers");
    await importFromDialog();
    expect(invokeMock).toHaveBeenCalledWith("import_from_dialog");
  });

  it("surfaces a picker the backend could not open", async () => {
    // Nothing has happened yet at this point, so the user needs telling —
    // otherwise clicking the import zone looks like it did nothing.
    invokeMock.mockRejectedValueOnce(new Error("ipc gone"));
    const { importFromDialog } = await import("./servers");
    await importFromDialog();
    expect(showToastMock).toHaveBeenCalledWith(expect.stringContaining("ipc gone"), "error");
  });
});
