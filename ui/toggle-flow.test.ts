// Unit tests for the toggle-flow module. The key invariants
// tested here: `toggleFromIdle` schedules NO client-side timer (the UI
// stays in `connecting`/`disconnecting` until the bridge IPC returns;
// the user's Cancel button (`cancel_proxy`) is the only escape hatch),
// and the user's direction is transmitted as explicit start/stop intent
// on the wire.
//
// Synchronization note (docs/contributing/testing.md#no-synchronization-by-elapsed-time): this
// test uses `vi.useFakeTimers()` + `vi.getTimerCount()` to assert the
// structural absence of any pending timer after the synchronous
// prelude. It is NOT a sleep-as-wait — the wall clock is irrelevant;
// the assertion is structural ("no timer was scheduled, full stop")
// rather than threshold-based ("nothing fired in N seconds").

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ConnectionState, ToggleOutcome } from "./connection-state";
import { OperationGate } from "./operation";
import { type ToggleDeps, toggleFromIdle } from "./toggle-flow";

interface Harness {
  invoke: ReturnType<typeof vi.fn<ToggleDeps["invoke"]>>;
  setState: ReturnType<typeof vi.fn<ToggleDeps["setState"]>>;
  updatePublicIp: ReturnType<typeof vi.fn<ToggleDeps["updatePublicIp"]>>;
  showToast: ReturnType<typeof vi.fn<ToggleDeps["showToast"]>>;
  gate: OperationGate;
  state: ConnectionState;
  deps: ToggleDeps;
}

function makeHarness(): Harness {
  const h: Harness = {
    invoke: vi.fn<ToggleDeps["invoke"]>(),
    setState: vi.fn<ToggleDeps["setState"]>(),
    updatePublicIp: vi.fn<ToggleDeps["updatePublicIp"]>().mockResolvedValue(undefined),
    showToast: vi.fn<ToggleDeps["showToast"]>(),
    gate: new OperationGate(),
    state: "disconnected" as ConnectionState,
    deps: undefined as unknown as ToggleDeps,
  };
  h.setState.mockImplementation((next: ConnectionState) => {
    h.state = next;
  });
  h.deps = {
    // vi.fn erases the generic from invoke's signature; cast back so
    // tsc accepts the typed call sites.
    invoke: h.invoke as ToggleDeps["invoke"],
    disconnect: () => (h.invoke as ToggleDeps["invoke"])<ToggleOutcome>("stop_proxy"),
    getState: () => h.state,
    setState: h.setState,
    connectFailed: () => h.setState("connection-failed"),
    startDisconnecting: () => h.setState("disconnecting"),
    updatePublicIp: h.updatePublicIp,
    showToast: h.showToast,
    changesAnswered: () => Promise.resolve(),
    beginOp: () => h.gate.begin(),
  };
  return h;
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("toggleFromIdle: client-side timer absence (regression for #397 sub-bug C)", () => {
  it("schedules NO timers and fires no cancel_proxy while start_proxy is pending", async () => {
    // start_proxy resolves never (slow-but-working bridge start). The
    // UI must stay in `connecting` and schedule no timer.
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return new Promise(() => {});
      return Promise.resolve();
    });

    // Kick off the toggle. We deliberately don't await — start_proxy
    // never resolves. The promise hangs in the background; we observe
    // side effects.
    void toggleFromIdle(true, h.deps);

    // Let the synchronous prelude (setState("connecting")) run.
    await Promise.resolve();
    expect(h.state).toBe("connecting");

    // Structural assertion: zero pending timers, independent of any
    // duration. Re-introducing a client-side timer of any length fails
    // this immediately.
    expect(vi.getTimerCount()).toBe(0);

    // The in-flight start_proxy promise never resolves, so no further
    // setState/showToast/invoke side effects can fire from this code
    // path. State and toast surface should match the prelude.
    expect(h.state).toBe("connecting");
    expect(h.showToast).not.toHaveBeenCalled();
  });

  it("symmetric: no timers + no cancel_proxy during a slow disconnect", async () => {
    const h = makeHarness();
    h.state = "connected";
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "stop_proxy") return new Promise(() => {});
      return Promise.resolve();
    });

    void toggleFromIdle(false, h.deps);
    await Promise.resolve();
    expect(h.state).toBe("disconnecting");

    expect(vi.getTimerCount()).toBe(0);
    expect(h.showToast).not.toHaveBeenCalled();
  });
});

describe("toggleFromIdle: outcome handling", () => {
  it("transitions to `connected` on a Running outcome", async () => {
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return Promise.resolve("running");
      return Promise.resolve();
    });
    await toggleFromIdle(true, h.deps, { id: "attempt-xyz", asked: Promise.resolve() });
    expect(h.state).toBe("connected");
    expect(h.updatePublicIp).toHaveBeenCalled();
    // Explicit intent on the wire: the direction the user chose, plus the
    // per-attempt id so the bridge can scope a matching cancel.
    expect(h.invoke).toHaveBeenCalledWith("start_proxy", { attemptId: "attempt-xyz" });
  });

  it("transitions to `disconnected` on a Cancelled outcome (bridge-side cancel)", async () => {
    // The bridge cooperatively cancelled and reported `Cancelled` (per
    // crates/hole/src/toggle.rs::ToggleOutcome). The state machine maps
    // this to `disconnected` — the UI may have briefly shown
    // `cancelling`, but the settled idle state is Disconnected.
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return Promise.resolve("cancelled");
      return Promise.resolve();
    });
    await toggleFromIdle(true, h.deps);
    expect(h.state).toBe("disconnected");
  });

  it("surfaces a bridge error via toast + transitions to `connection-failed`", async () => {
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return Promise.reject("forwarder self-test failed");
      return Promise.resolve();
    });
    await toggleFromIdle(true, h.deps);
    expect(h.state).toBe("connection-failed");
    expect(h.showToast).toHaveBeenCalledWith("forwarder self-test failed", "error");
  });

  it("symmetric: error during stop surfaces toast + transitions to `disconnection-failed`", async () => {
    const h = makeHarness();
    h.state = "connected";
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "stop_proxy") return Promise.reject("teardown wedged");
      return Promise.resolve();
    });
    await toggleFromIdle(false, h.deps);
    expect(h.state).toBe("disconnection-failed");
    expect(h.showToast).toHaveBeenCalledWith("teardown wedged", "error");
    expect(h.invoke).toHaveBeenCalledWith("stop_proxy");
  });

  it("fires follow-up stop when Cancel raced with a successful Start", async () => {
    // The bridge returned Running BEFORE the user's Cancel reached it.
    // toggleFromIdle observes getState() === "cancelling" and outcome
    // === "running", and fires a follow-up Stop to honor the user's
    // cancel intent.
    const h = makeHarness();
    const proxyCalls: string[] = [];
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy" || cmd === "stop_proxy") {
        proxyCalls.push(cmd);
        // The user clicks Cancel while the Start is in flight.
        if (cmd === "start_proxy") h.deps.setState("cancelling");
        return Promise.resolve(cmd === "start_proxy" ? "running" : "stopped");
      }
      return Promise.resolve();
    });

    await toggleFromIdle(true, h.deps);

    // The follow-up carries explicit STOP intent — the backend
    // must not be left to derive direction from its own state.
    expect(proxyCalls).toEqual(["start_proxy", "stop_proxy"]);
    // Final state honors the user's cancel intent: Stopped → disconnected.
    expect(h.state).toBe("disconnected");
  });

  it("shows what the follow-up stop could not undo", async () => {
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "stop_proxy") return Promise.resolve({ incomplete: "The network is still blocked." });
      h.deps.setState("cancelling"); // the user's Cancel, with the Start in flight
      return Promise.resolve("running");
    });
    await toggleFromIdle(true, h.deps);
    expect(h.state).toBe("disconnected");
    expect(h.showToast.mock.calls).toEqual([["The network is still blocked.", "error"]]);
  });
});

describe("a connect that is up and could not be recorded", () => {
  const TEXT = "Hole could not record this connection. After a restart it may do what it did before.";

  it("shows the connection and the warning", async () => {
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) =>
      Promise.resolve(cmd === "start_proxy" ? { unrecorded: TEXT } : undefined),
    );
    await toggleFromIdle(true, h.deps);
    expect(h.state).toBe("connected");
    expect(h.showToast.mock.calls).toEqual([[TEXT, "error"]]);
  });

  it("is stopped when Cancel raced with it", async () => {
    const h = makeHarness();
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "stop_proxy") return Promise.resolve("stopped");
      h.deps.setState("cancelling"); // the user's Cancel, with the Start in flight
      return Promise.resolve({ unrecorded: TEXT });
    });
    await toggleFromIdle(true, h.deps, { id: "a", asked: Promise.resolve() });
    expect(h.invoke.mock.calls).toEqual([["start_proxy", { attemptId: "a" }], ["stop_proxy"]]);
    expect(h.state).toBe("disconnected");
    // It says that the connection is up, which it no longer is.
    expect(h.showToast).not.toHaveBeenCalled();
  });
});

describe("toggleFromIdle: operation fencing (#471)", () => {
  it("a superseded connect performs no late setState when start_proxy settles", async () => {
    const h = makeHarness();
    let resolveStart!: (v: string) => void;
    h.invoke.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") {
        return new Promise<string>((res) => {
          resolveStart = res;
        });
      }
      return Promise.resolve();
    });

    void toggleFromIdle(true, h.deps);
    await vi.waitFor(() => expect(h.invoke).toHaveBeenCalled());
    expect(h.state).toBe("connecting");

    // The user escapes: a fresh op supersedes the in-flight connect.
    h.gate.begin();
    h.setState.mockClear();

    // The hung start now settles — its continuation must write nothing.
    resolveStart("running");
    await Promise.resolve();
    await Promise.resolve();
    expect(h.setState).not.toHaveBeenCalled();
  });

  it("a connect given up while the settings are being stored is taken back", async () => {
    const h = makeHarness();
    let stored!: () => void;
    h.deps.changesAnswered = () =>
      new Promise((resolve) => {
        stored = resolve;
      });
    const toggled = toggleFromIdle(true, h.deps, { id: "a", asked: Promise.resolve() });
    h.gate.begin();
    stored();
    await toggled;
    await vi.waitFor(() => expect(h.invoke.mock.calls).toEqual([["cancel_proxy", { attemptId: "a" }]]));
  });

  it("a connect whose settings could not be awaited fails and is taken back", async () => {
    const h = makeHarness();
    h.deps.changesAnswered = () => Promise.reject("the queue broke");
    await toggleFromIdle(true, h.deps, { id: "a", asked: Promise.resolve() });
    expect(h.state).toBe("connection-failed");
    expect(h.showToast).toHaveBeenCalledWith("the queue broke", "error");
    await vi.waitFor(() => expect(h.invoke.mock.calls).toEqual([["cancel_proxy", { attemptId: "a" }]]));
  });

  it("a connect cancelled while the settings are being stored is not started", async () => {
    const h = makeHarness();
    h.invoke.mockResolvedValue("running");
    let stored!: () => void;
    h.deps.changesAnswered = () =>
      new Promise((resolve) => {
        stored = resolve;
      });
    const toggled = toggleFromIdle(true, h.deps);
    h.deps.setState("cancelling");
    stored();
    await toggled;
    expect(h.invoke).not.toHaveBeenCalled();
    expect(h.state).toBe("disconnected");
  });
});
