// The whole dashboard over a bridge that answers nothing, or refuses this account. Each request that the app sends on to a
// bridge that answers nothing stays open.

import { beforeEach, describe, expect, it, vi } from "vitest";
import html from "./index.html?raw";

const OF_THE_BRIDGE = ["get_proxy_status", "get_metrics", "get_diagnostics"];
const CLICKS = ["start_proxy", "stop_proxy"];
/** The requests to the app that are open, in the order they came, and how to answer each. */
let open: { command: string; answer: (value: unknown) => void }[];
/** What the app shows when it is asked. */
let snapshot: object;
const events: Record<string, (event: { payload: unknown }) => unknown> = {};

vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {},
  invoke: (command: string) => {
    if ([...OF_THE_BRIDGE, ...CLICKS].includes(command)) {
      return new Promise((answer) => open.push({ command, answer }));
    }
    const answers: Record<string, unknown> = {
      get_snapshot: snapshot,
      get_settings: { kind: "none", notice: "Hole's service isn't answering." },
      get_user_config: { theme: "dark" },
      get_autostart: false,
      get_public_ip: { ip: "192.0.2.1", country_code: "XX" },
    };
    return command in answers
      ? Promise.resolve(answers[command])
      : Promise.reject(new Error(`no answer stated for ${command}`));
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: async (event: string, handler: (event: { payload: unknown }) => unknown) => {
    events[event] = handler;
    return () => {};
  },
}));
vi.mock("@tauri-apps/api/app", () => ({ getVersion: async () => "1.2.3" }));
vi.mock("@tauri-apps/plugin-log", () => ({ error: async () => {}, warn: async () => {} }));
vi.mock("overlayscrollbars", () => ({ OverlayScrollbars: vi.fn() }));
vi.mock("flag-icons/css/flag-icons.min.css", () => ({}));
vi.mock("overlayscrollbars/overlayscrollbars.css", () => ({}));

const CONNECTED = {
  seq: 3,
  state: "connected",
  bridge_notice: null,
  bridge_answers: true,
  breakdown: null,
  disconnect_lifts_block: true,
  may_still_run: false,
};
/** The bridge was connected when it fell silent. */
const SILENT = {
  ...CONNECTED,
  seq: 4,
  state: "silent",
  bridge_notice: "Bridge not responding",
  bridge_answers: false,
};
/** It had told of no connection. */
const SILENT_IDLE = { ...SILENT, state: "stopped" };
/** The bridge refuses this account, and the service has published that it is connected. */
const REFUSED = { ...CONNECTED, seq: 4, bridge_answers: false };
const STATUS = {
  ...CONNECTED,
  uptime_secs: 9,
  invalid_filters: [],
  udp_proxy_available: true,
  ipv6_bypass_available: false,
  folder_repair: null,
};

/** Runs until no promise can make progress. */
const settled = () => new Promise<void>((resolve) => setImmediate(resolve));
/** Opens the dashboard. Answers what its opening came to, if it came to an end. */
async function opened() {
  let result: unknown = "still opening";
  void import("./main").then(async ({ initDone }) => {
    result = await initDone;
  });
  await vi.dynamicImportSettled();
  await settled();
  return result;
}
/** Every timer of the page fires once. */
async function tick() {
  for (const [fires] of vi.mocked(setInterval).mock.calls) (fires as () => void)();
  await settled();
}
async function answer(command: string, value: unknown) {
  open
    .splice(
      open.findIndex((request) => request.command === command),
      1,
    )[0]
    .answer(value);
  await settled();
}
const word = () => document.getElementById("status-word")!.textContent;
const offersDisconnect = () => !document.getElementById("disconnect-btn")!.hidden;
const figures = () =>
  ["downloaded", "uploaded", "download-speed", "upload-speed", "uptime"].map(
    (figure) => document.getElementById(`stat-${figure}`)!.textContent,
  );
const NO_FIGURES = ["--", "--", "--", "--", "--"];

beforeEach(() => {
  vi.resetModules();
  vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  vi.stubGlobal("setInterval", vi.fn());
  document.body.innerHTML = new DOMParser().parseFromString(html, "text/html").body.innerHTML;
  open = [];
});

describe("a dashboard over a bridge that answers nothing", () => {
  it("opens, and shows what the app knows", async () => {
    snapshot = SILENT_IDLE;
    expect(await opened()).toEqual({ ok: true, error: null });
    expect(word()).toBe("Bridge not responding");
    expect(offersDisconnect()).toBe(true);
  });

  it("asks nothing again that is still unanswered", async () => {
    snapshot = SILENT;
    await opened();
    await tick();
    await tick();
    expect(open.map(({ command }) => command).sort()).toEqual([...OF_THE_BRIDGE].sort());

    await answer("get_metrics", { bytes_in: 0, bytes_out: 0, speed_in_bps: 0, speed_out_bps: 0, uptime_secs: 0 });
    await tick();
    expect(open.map(({ command }) => command).sort()).toEqual([...OF_THE_BRIDGE].sort());
  });

  const everyDot = () =>
    ["diag-bridge", "diag-network", "cap-udp", "cap-ipv6"].map((id) => document.getElementById(id)!.className);
  const unknown = ["nd unknown", "nd unknown", "nd unknown", "nd unknown"];
  const capabilityTitles = () => ["cap-udp", "cap-ipv6"].map((id) => document.getElementById(id)!.title);
  const silence: [string, object, (silent: object) => Promise<unknown> | unknown][] = [
    ["an event", SILENT, (payload) => events["proxy-state-changed"]({ payload })],
    ["an event that it refuses this account", REFUSED, (payload) => events["proxy-state-changed"]({ payload })],
    [
      "an event over the app's own Connect",
      { ...SILENT, state: "connecting" },
      (payload) => events["proxy-state-changed"]({ payload }),
    ],
    [
      "the answer to a click",
      { ...SILENT, state: "disconnecting" },
      async (silent) => {
        document.getElementById("power-btn")!.click();
        await settled();
        await answer("stop_proxy", silent);
        // The event that carries the same is no news.
        await events["proxy-state-changed"]({ payload: silent });
      },
    ],
  ];

  it.each(silence)("drops what the bridge told of before it fell silent, told by %s", async (_, silent, tell) => {
    snapshot = CONNECTED;
    await opened();
    await answer("get_proxy_status", STATUS);
    await answer("get_diagnostics", { app: "ok", bridge: "ok", network: "ok" });
    await answer("get_metrics", { bytes_in: 9, bytes_out: 9, speed_in_bps: 9e6, speed_out_bps: 9, uptime_secs: 9 });
    expect([word(), ...figures()]).toEqual(["Connected", "9 B", "9 B", "9.0 Mbps", "0 Kbps", "9s"]);
    expect(everyDot()).toEqual(["nd ok", "nd ok", "nd ok", "nd error"]);

    await tell(silent);

    expect(figures()).toEqual(NO_FIGURES);
    expect(everyDot()).toEqual(unknown);
    expect(capabilityTitles()).toEqual(["UDP proxy: unknown", "IPv6 bypass: unknown"]);
  });

  const shown = () => [...figures(), ...everyDot()];
  const FIGURES = { bytes_in: 9, bytes_out: 9, speed_in_bps: 9e6, speed_out_bps: 9, uptime_secs: 9 };

  it.each([
    ["it fell silent", SILENT],
    ["it refused this account", REFUSED],
  ])("is not repainted by what the bridge told of before %s", async (_, unheard) => {
    snapshot = unheard;
    await opened();
    await answer("get_proxy_status", STATUS);
    await answer("get_diagnostics", { app: "ok", bridge: "ok", network: "ok" });
    await answer("get_metrics", FIGURES);
    expect(shown()).toEqual([...NO_FIGURES, ...unknown]);
  });

  it("shows the connection, and nothing that only an answer tells, to an account that the bridge refuses", async () => {
    snapshot = REFUSED;
    await opened();
    // What the app answers for a request that was refused.
    const refused = {
      ...STATUS,
      ...REFUSED,
      uptime_secs: 0,
      invalid_filters: null,
      udp_proxy_available: null,
      ipv6_bypass_available: null,
    };
    await answer("get_proxy_status", refused);
    await answer("get_diagnostics", { app: "ok", bridge: "unknown", network: "unknown" });
    await answer("get_metrics", ZERO);
    expect([word(), ...shown()]).toEqual(["Connected", ...NO_FIGURES, ...unknown]);

    // Access was given.
    await events["proxy-state-changed"]({ payload: { ...CONNECTED, seq: 5 } });
    await tick();
    await answer("get_proxy_status", { ...STATUS, seq: 5 });
    await answer("get_metrics", FIGURES);
    expect(figures()).toEqual(["9 B", "9 B", "9.0 Mbps", "0 Kbps", "9s"]);
    expect(capabilityTitles()).toEqual(["UDP proxy: available", "IPv6 bypass: unavailable on this connection"]);
  });

  /** How high the curve of the download speed stands over each second, oldest first. */
  const curve = () =>
    document
      .querySelector("#graph-svg > polyline[stroke='var(--green)']")!
      .getAttribute("points")!
      .split(" ")
      .map((point) => 80 - Number(point.split(",")[1]));
  const flat = (seconds: number) => Array<number>(seconds).fill(0);
  const ZERO = { bytes_in: 0, bytes_out: 0, speed_in_bps: 0, speed_out_bps: 0, uptime_secs: 0 };

  it.each([
    ["a bridge that answers nothing", SILENT, () => {}],
    // The app answers zeros for it at once.
    ["a bridge that is gone", { ...SILENT_IDLE, bridge_notice: "Bridge stopped" }, () => answer("get_metrics", ZERO)],
    ["a bridge that refuses this account", REFUSED, () => answer("get_metrics", ZERO)],
  ])("lets the graph run out a second at a time over %s", async (_, unheard, answers) => {
    snapshot = CONNECTED;
    await opened();
    await answer("get_metrics", FIGURES);
    expect(curve()).toEqual([...flat(59), 80]);
    await tick();

    await events["proxy-state-changed"]({ payload: unheard });
    expect(figures()).toEqual(NO_FIGURES);
    expect(curve()).toEqual([...flat(59), 80]);
    // Real figures, from before.
    await answer("get_metrics", FIGURES);
    expect(curve()).toEqual([...flat(59), 80]);

    await tick();
    await answers();
    expect(curve()).toEqual([...flat(58), 80, 0]);
    // Another word for it is not another second.
    await events["proxy-state-changed"]({ payload: { ...unheard, seq: 5 } });
    expect(curve()).toEqual([...flat(58), 80, 0]);
    for (let second = 2; second < 60; second++) {
      await tick();
      await answers();
    }
    expect(curve()).toEqual([80, ...flat(59)]);
    await tick();
    expect(curve()).toEqual(flat(60));
    expect(shown()).toEqual([...NO_FIGURES, ...unknown]);
  });

  it("is not cleared by a silence that is over", async () => {
    snapshot = { ...CONNECTED, seq: 5 };
    await opened();
    await answer("get_proxy_status", { ...STATUS, seq: 5 });
    await answer("get_diagnostics", { app: "ok", bridge: "ok", network: "ok" });
    await answer("get_metrics", FIGURES);
    const before = shown();
    expect(before).not.toContain("--");
    await events["proxy-state-changed"]({ payload: SILENT });
    expect(shown()).toEqual(before);
  });

  it("ends what the bridge was doing when it fell silent", async () => {
    snapshot = SILENT;
    await opened();
    expect(word()).toBe("Bridge not responding");
    document.getElementById("power-btn")!.click();
    await settled();
    expect(open.at(-1)?.command).toBe("stop_proxy");
  });
});
