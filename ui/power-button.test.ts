// The power button over a table of what the app says: what it draws, what a click asks for, and what the person is told.

import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ConnectionState, Snapshot } from "./types";

/// A command the page has sent. The test answers it, and says later how the request ended.
interface Sent {
  command: string;
  answer(snapshot: Snapshot): void;
  refuse(reason: unknown): void;
  end(text: string | null): void;
}
let sent: Sent[];
const updatePublicIp = vi.fn().mockResolvedValue(undefined);
const showToast = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage = (_: unknown) => {};
  },
  invoke: (command: string, args: { done: { onmessage: (text: string | null) => void } }) =>
    new Promise((answer, refuse) => {
      sent.push({ command, answer, refuse, end: (text) => args.done.onmessage(text) });
    }),
}));
/// What the app names a silent bridge with.
const NOTICE = "Bridge not responding";

vi.mock("./ip-display", () => ({ updatePublicIp }));
vi.mock("./toast", () => ({ showToast }));

const snapshot = (seq: number, state: ConnectionState, rest: Partial<Snapshot> = {}): Snapshot => {
  const common = {
    seq,
    bridge_answers: state !== "silent" && state !== "checking",
    breakdown: null,
    disconnect_lifts_block: false,
    may_still_run: false,
    ...rest,
  };
  return state === "silent" || state === "checking"
    ? { ...common, state, bridge_notice: rest.bridge_notice ?? NOTICE }
    : { ...common, state, bridge_notice: rest.bridge_notice ?? null };
};

const el = (id: string) => document.getElementById(id)!;
const power = () => el("power-btn").click();
const word = () => el("status-word").textContent;
const commands = () => sent.map(({ command }) => command);
const toasts = () => showToast.mock.calls;

beforeEach(() => {
  vi.clearAllMocks();
  vi.resetModules();
  vi.spyOn(console, "error").mockImplementation(() => {});
  sent = [];
});

/// Opens a dashboard that has been `told` this. Returns how the app tells it more.
async function dashboard(...told: Snapshot[]) {
  document.body.innerHTML =
    '<button id="power-btn"></button><span id="status-word">Disconnected</span><button id="disconnect-btn" hidden></button>';
  const { initPowerButton } = await import("./power-button");
  const { applySnapshot } = await import("./snapshot");
  initPowerButton();
  for (const snapshot of told) applySnapshot(snapshot);
  return applySnapshot;
}

/// Runs what the page does next until it waits for the app: a macrotask comes after every promise that can go on.
const idle = () =>
  new Promise<void>((resolve) => {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = () => {
      port1.close();
      resolve();
    };
    port2.postMessage(null);
  });

const STILL_DISCONNECTING = ["Hole is still disconnecting. The connection may still be active.", "info"];

describe("what is shown", () => {
  it.each([
    ["stopped", "Disconnected", "off", "power-btn off", true],
    ["connecting", "Connecting...", "transitioning", "power-btn transitioning", false],
    ["reconnecting", "Reconnecting...", "transitioning", "power-btn transitioning", false],
    ["connected", "Connected", "on", "power-btn on", false],
    ["disconnecting", "Disconnecting...", "transitioning", "power-btn transitioning", false],
    ["connect_failed", "Connection failed", "off", "power-btn off failed-off", true],
    ["disconnect_failed", "Disconnect failed", "on", "power-btn on failed-on", false],
    ["silent", NOTICE, "off", "power-btn on", false],
    ["checking", NOTICE, "transitioning", "power-btn transitioning", true],
  ] as const)("%s", async (state, text, wordClass, buttonClass, offersDisconnect) => {
    const says = await dashboard(snapshot(1, state, { disconnect_lifts_block: true }));
    expect([word(), el("status-word").className, el("power-btn").className]).toEqual([text, wordClass, buttonClass]);
    expect(el("disconnect-btn").hidden, "over a block").toBe(!offersDisconnect);
    says(snapshot(2, state));
    expect(el("disconnect-btn").hidden, "without a block").toBe(true);
    says(snapshot(3, state, { may_still_run: true }));
    expect(el("disconnect-btn").hidden, "what may still run").toBe(!offersDisconnect);
  });

  it("says of Disconnect that it lifts a block only over one", async () => {
    const says = await dashboard(snapshot(1, "checking", { may_still_run: true }));
    expect(el("disconnect-btn").textContent).toBe("Disconnect");
    says(snapshot(2, "checking", { disconnect_lifts_block: true, may_still_run: true }));
    expect(el("disconnect-btn").textContent).toBe("Disconnect (lifts the block)");
  });

  // What the service publishes is shown as an answer is. Without it, the notice says that there is no access.
  it.each([
    ["connected", null, "Connected", "stop_proxy", false],
    ["connecting", null, "Connecting...", "stop_proxy", false],
    ["disconnecting", null, "Disconnecting...", "stop_proxy", false],
    ["stopped", null, "Disconnected", "start_proxy", true],
    ["stopped", "No access to the bridge", "No access to the bridge", "start_proxy", false],
  ] as const)("to an account without access: %s, %s", async (state, bridge_notice, text, command, offersDisconnect) => {
    const refused = { bridge_answers: false, bridge_notice };
    const says = await dashboard(snapshot(1, state, refused));
    expect([word(), el("disconnect-btn").hidden]).toEqual([text, true]);
    // The app tells of no block while nothing is published.
    says(snapshot(2, state, { ...refused, disconnect_lifts_block: bridge_notice === null }));
    expect([word(), el("disconnect-btn").hidden]).toEqual([text, !offersDisconnect]);
    power();
    await idle();
    expect(commands()).toEqual([command]);
  });

  it("names a bridge that did not answer in place of Disconnected, until it answers", async () => {
    const says = await dashboard(snapshot(1, "stopped", { bridge_notice: "Bridge stopped" }));
    expect(word()).toBe("Bridge stopped");
    says(snapshot(2, "connecting", { bridge_notice: "Bridge stopped" }));
    expect(word()).toBe("Connecting...");
    says(snapshot(3, "stopped"));
    expect(word()).toBe("Disconnected");
  });

  it("is the newest that the app said, in whatever order it arrives", async () => {
    const says = await dashboard(snapshot(5, "connect_failed"));
    says(snapshot(4, "connecting"));
    says(snapshot(5, "stopped"));
    expect(word()).toBe("Connection failed");
    says(snapshot(6, "stopped"));
    expect(word()).toBe("Disconnected");
  });

  it("is the same in the dashboard that was clicked and in one that was not", async () => {
    const drawn = () => [el("power-btn").outerHTML, el("status-word").outerHTML, el("disconnect-btn").outerHTML];
    const connecting = snapshot(2, "connecting", { disconnect_lifts_block: true });
    await dashboard(snapshot(1, "stopped"));
    power();
    await idle();
    sent[0].answer(connecting);
    await idle();
    const clicked = drawn();
    vi.resetModules();
    await dashboard(snapshot(1, "stopped"), connecting);
    expect(drawn()).toEqual(clicked);
  });
});

describe("a click on the power button", () => {
  it.each([
    ["stopped", "start_proxy", []],
    ["connect_failed", "start_proxy", []],
    ["checking", "start_proxy", []],
    ["connecting", "stop_proxy", []],
    ["reconnecting", "stop_proxy", []],
    ["connected", "stop_proxy", []],
    ["disconnect_failed", "stop_proxy", []],
    ["silent", "stop_proxy", []],
    ["disconnecting", "stop_proxy", [STILL_DISCONNECTING]],
  ] as const)("on %s asks for %s", async (state, command, told) => {
    await dashboard(snapshot(1, state, { disconnect_lifts_block: true }));
    power();
    await idle();
    expect(commands()).toEqual([command]);
    expect(toasts()).toEqual(told);
  });

  it("shows what it does while that goes on", async () => {
    await dashboard(snapshot(1, "stopped"));
    power();
    await idle();
    sent[0].answer(snapshot(2, "connecting"));
    await idle();
    expect(word()).toBe("Connecting...");
  });

  it("does not undo what the app has said since", async () => {
    const says = await dashboard(snapshot(1, "stopped"));
    power();
    await idle();
    says(snapshot(3, "connected"));
    sent[0].answer(snapshot(2, "connecting"));
    await idle();
    expect(word()).toBe("Connected");
  });

  it.each(["before", "after"])("made again %s the app answers takes the connect back", async (when) => {
    await dashboard(snapshot(1, "stopped"));
    power();
    if (when === "before") power();
    await idle();
    expect(commands()).toEqual(["start_proxy"]);
    sent[0].answer(snapshot(2, "connecting"));
    await idle();
    if (when === "after") power();
    await idle();
    expect(commands()).toEqual(["start_proxy", "stop_proxy"]);
    sent[1].answer(snapshot(3, "disconnecting"));
    await idle();
    expect(word()).toBe("Disconnecting...");
    expect(toasts()).toEqual([]);
  });

  it("joins a disconnect that hangs each time, and connects once it has ended", async () => {
    const says = await dashboard(snapshot(1, "connected"));
    power();
    await idle();
    sent[0].answer(snapshot(2, "disconnecting"));
    for (const again of [1, 2]) {
      await idle();
      power();
      await idle();
      sent[again].answer(snapshot(2, "disconnecting"));
    }
    await idle();
    expect(commands()).toEqual(["stop_proxy", "stop_proxy", "stop_proxy"]);
    expect(toasts()).toEqual([STILL_DISCONNECTING, STILL_DISCONNECTING]);
    says(snapshot(3, "stopped"));
    power();
    await idle();
    expect(commands().at(-1)).toBe("start_proxy");
  });

  it("disconnects again after a disconnect that failed", async () => {
    const says = await dashboard(snapshot(1, "connected"));
    power();
    await idle();
    sent[0].answer(snapshot(2, "disconnecting"));
    await idle();
    says(snapshot(3, "disconnect_failed"));
    sent[0].end("The disconnect did not finish.");
    power();
    await idle();
    expect(commands()).toEqual(["stop_proxy", "stop_proxy"]);
    expect(toasts()).toEqual([["The disconnect did not finish.", "error"]]);
  });

  it("that the app cannot take is told, and the next one is sent", async () => {
    await dashboard(snapshot(1, "stopped"));
    power();
    await idle();
    sent[0].refuse("no");
    await idle();
    expect(word()).toBe("Disconnected");
    expect(toasts()).toEqual([["no", "error"]]);
    power();
    await idle();
    expect(commands()).toEqual(["start_proxy", "start_proxy"]);
  });

  it.each([
    [null, []],
    ["The server did not answer.", [["The server did not answer.", "error"]]],
  ])("whose request ended with the text %s", async (text, told) => {
    await dashboard(snapshot(1, "stopped"));
    power();
    await idle();
    sent[0].end(text);
    expect(toasts()).toEqual(told);
  });
});

describe("Disconnect under a block", () => {
  it("disconnects", async () => {
    await dashboard(snapshot(1, "stopped", { disconnect_lifts_block: true }));
    el("disconnect-btn").click();
    await idle();
    expect(commands()).toEqual(["stop_proxy"]);
    sent[0].answer(snapshot(2, "disconnecting", { disconnect_lifts_block: true }));
    await idle();
    expect(el("disconnect-btn").hidden).toBe(true);
  });

  it("takes back a connect clicked just before it", async () => {
    await dashboard(snapshot(1, "stopped", { disconnect_lifts_block: true }));
    power();
    el("disconnect-btn").click();
    await idle();
    sent[0].answer(snapshot(2, "connecting", { disconnect_lifts_block: true }));
    await idle();
    expect(commands()).toEqual(["start_proxy", "stop_proxy"]);
  });
});

describe("the reason why a connection ended by itself", () => {
  const broken = (seq: number) => ({ breakdown: { seq, reason: "the connection was lost" } });
  const toast = ["the connection was lost", "error"];

  it.each([
    ["connected", "stopped"],
    ["connected", "disconnecting"],
    // The bridge's own connect at its start.
    ["connecting", "stopped"],
    // The page was not told of everything in between.
    ["stopped", "stopped"],
    ["connected", "connecting"],
  ] as const)("is told with the snapshot it came with, from %s to %s", async (before, after) => {
    const says = await dashboard(snapshot(1, before));
    says(snapshot(3, after, broken(2)));
    expect(toasts()).toEqual([toast]);
  });

  it("is told once, though the app goes on telling it", async () => {
    const says = await dashboard(snapshot(1, "connected"));
    says(snapshot(2, "disconnecting", broken(2)));
    says(snapshot(2, "disconnecting", broken(2)));
    says(snapshot(3, "stopped", broken(2)));
    says(snapshot(4, "connecting", broken(2)));
    says(snapshot(5, "stopped", { ...broken(2), disconnect_lifts_block: true }));
    expect(toasts()).toEqual([toast]);
  });

  it("is told again of the next connection, whatever the page missed of that", async () => {
    const says = await dashboard(snapshot(1, "connected"));
    says(snapshot(2, "stopped", broken(2)));
    says(snapshot(5, "stopped", broken(5)));
    expect(toasts()).toEqual([toast, toast]);
  });

  it("is not told to a dashboard that opens after it", async () => {
    const says = await dashboard(snapshot(1, "stopped", broken(1)));
    says(snapshot(2, "stopped", broken(1)));
    expect(toasts()).toEqual([]);
  });

  it.each([
    ["connected", "stopped"],
    ["connecting", "stopped"],
    ["connecting", "connect_failed"],
  ] as const)("is told only if the app gives one, from %s to %s", async (before, after) => {
    const says = await dashboard(snapshot(1, before));
    says(snapshot(2, after));
    expect(toasts()).toEqual([]);
  });
});

it("looks the public IP up again each time the connection has changed, and not on the way", async () => {
  const says = await dashboard(snapshot(1, "stopped"));
  const lookups = (next: Snapshot) => {
    says(next);
    return updatePublicIp.mock.calls.length;
  };
  expect(lookups(snapshot(2, "connecting"))).toBe(0);
  expect(lookups(snapshot(3, "connected"))).toBe(1);
  expect(lookups(snapshot(4, "connected", { disconnect_lifts_block: true }))).toBe(1);
  expect(lookups(snapshot(5, "disconnecting"))).toBe(1);
  expect(lookups(snapshot(6, "disconnect_failed"))).toBe(2);
  expect(lookups(snapshot(7, "stopped"))).toBe(3);
  expect(lookups(snapshot(8, "stopped", { bridge_notice: "Bridge stopped" }))).toBe(3);
  expect(lookups(snapshot(9, "connected"))).toBe(4);
  expect(lookups(snapshot(10, "silent"))).toBe(5);
});
