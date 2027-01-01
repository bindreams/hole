import { beforeEach, describe, expect, it, vi } from "vitest";
import type { IdleState, ToggleOutcome } from "./connection-state";
import type { BridgeConnection, ProxyStatus } from "./types";

/// Every command but `ask_connect`, which has `askConnectMock`.
const invokeMock = vi.fn();
const askConnectMock = vi.fn();
const showToastMock = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage = (_: unknown) => {};
  },
  invoke: async (...args: unknown[]) => {
    if (args[0] === "ask_connect") return askConnectMock(...args);
    if (args[0] !== "stop_proxy") return invokeMock(...args);
    // The call ends once the app has the disconnect. How that ended comes later.
    const { done } = args[1] as { done: { onmessage: (answer: unknown) => void } };
    void Promise.resolve(invokeMock("stop_proxy")).then(
      (ended) => done.onmessage({ ended }),
      (failed) => done.onmessage({ failed }),
    );
  },
}));
vi.mock("./ip-display", () => ({ updatePublicIp: vi.fn().mockResolvedValue(undefined) }));
vi.mock("./toast", () => ({ showToast: showToastMock }));

/// Build a full `ProxyStatus` from the fields a test cares about; the rest
/// default to the "nothing to surface" shape (no error, no invalid filters,
/// unknown caps).
function fullStatus(o: Partial<ProxyStatus> & { state: BridgeConnection; state_seq: number }): ProxyStatus {
  return {
    uptime_secs: 0,
    error: null,
    bridge_notice: null,
    invalid_filters: [],
    udp_proxy_available: null,
    folder_repair: null,
    ipv6_bypass_available: null,
    block_in_force: false,
    released_at: 0,
    own_disconnect: false,
    ...o,
  };
}

beforeEach(() => {
  // vi.resetModules() does NOT re-run the vi.mock factories, so the showToast /
  // updatePublicIp mock fns persist across tests and accumulate calls. Clear all
  // mock call history each test so toast assertions are load-bearing.
  vi.clearAllMocks();
  invokeMock.mockReset();
  askConnectMock.mockReset();
  askConnectMock.mockResolvedValue(undefined);
  showToastMock.mockReset();
  document.body.innerHTML = `<button id="power-btn"></button><span id="status-word"></span><button id="disconnect-btn" hidden></button>`;
  vi.resetModules();
});

// Drain a bounded microtask chain deterministically (no timers) so a settled
// invoke's continuation runs before the assertion.
const flush = async () => {
  for (let i = 0; i < 6; i++) await Promise.resolve();
};

describe("power-button state machine", () => {
  it("starts in `disconnected`", async () => {
    const { initPowerButton, getConnectionState } = await import("./power-button");
    initPowerButton();
    expect(getConnectionState()).toBe("disconnected");
  });

  it("transitions to `connecting` on click from `disconnected`", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("connecting");
  });

  it("transitions to `cancelling` and fires cancel_proxy on click from `connecting`", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    await flush();
    // Now in `connecting`; click again.
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("cancelling");
    const cancelCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === "cancel_proxy");
    expect(cancelCalls).toHaveLength(1);
  });

  it("threads one non-empty attempt id to both start_proxy and cancel_proxy (#465)", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton } = await import("./power-button");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click(); // disconnected → connecting, fires start_proxy
    await flush();
    btn.click(); // connecting → cancelling, fires cancel_proxy
    await flush();

    const startCall = invokeMock.mock.calls.find(([cmd]) => cmd === "start_proxy");
    const cancelCall = invokeMock.mock.calls.find(([cmd]) => cmd === "cancel_proxy");
    const startId = (startCall?.[1] as { attemptId: string } | undefined)?.attemptId;
    const cancelId = (cancelCall?.[1] as { attemptId: string } | undefined)?.attemptId;
    expect(typeof startId).toBe("string");
    expect(startId).toBeTruthy();
    // The cancel targets the SAME attempt the start opened — this is the whole
    // point of the fix (the bridge matches the cancel to that start by id).
    expect(cancelId).toBe(startId);
  });

  it("records the click in the app before it asks for the start or the cancel", async () => {
    let recorded!: () => void;
    askConnectMock.mockReturnValue(
      new Promise<void>((resolve) => {
        recorded = resolve;
      }),
    );
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton } = await import("./power-button");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click();
    // At the click, not a moment later.
    expect(askConnectMock).toHaveBeenCalledTimes(1);
    await flush();
    btn.click();
    await flush();
    expect(invokeMock).not.toHaveBeenCalled();

    recorded();
    await flush();

    const args = askConnectMock.mock.calls[0][1];
    expect(invokeMock.mock.calls).toEqual([
      ["start_proxy", args],
      ["cancel_proxy", args],
    ]);
  });

  it("fails the connect when the click could not be recorded", async () => {
    askConnectMock.mockRejectedValue("no such command");
    const { initPowerButton, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("connection-failed");
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("mints a fresh attempt id for each connect attempt (#465)", async () => {
    const { initPowerButton } = await import("./power-button");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;

    // Attempt 1: start settles as `cancelled` → back to the disconnected idle.
    invokeMock.mockResolvedValueOnce("cancelled");
    btn.click();
    await flush();
    const id1 = (invokeMock.mock.calls.find(([c]) => c === "start_proxy")?.[1] as { attemptId: string }).attemptId;

    // Attempt 2: a fresh connect mints a different id.
    invokeMock.mockReturnValue(new Promise(() => {}));
    btn.click();
    await flush();
    const startCalls = invokeMock.mock.calls.filter(([c]) => c === "start_proxy");
    const id2 = (startCalls[startCalls.length - 1][1] as { attemptId: string }).attemptId;
    expect(id2).toBeTruthy();
    expect(id2).not.toBe(id1);
  });

  it("updateProxyStatus writes through when current state is idle", async () => {
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    const { state, changed } = updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    expect(state).toBe("connected");
    expect(changed).toBe(true);
    expect(getConnectionState()).toBe("connected");
  });

  it("names a bridge that did not answer, and drops the name once it answers", async () => {
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    const word = document.getElementById("status-word")!;
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    expect(word.textContent).toBe("Connected");
    const refused = updateProxyStatus(
      fullStatus({ state: "stopped", state_seq: 2, bridge_notice: "No access to the bridge" }),
    );
    expect(refused.changed).toBe(true);
    expect(word.textContent).toBe("No access to the bridge");
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 3, bridge_notice: "Bridge stopped" }));
    expect(word.textContent).toBe("Bridge stopped");
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 4 }));
    expect(word.textContent).toBe("Disconnected");
  });

  it("names a bridge that did not answer when the event reports it", async () => {
    const { initPowerButton, applyProxyStateObservation } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(1, "stopped", null, "Bridge not installed");
    expect(document.getElementById("status-word")!.textContent).toBe("Bridge not installed");
  });

  it("a change of the name alone is no change of the connection, so the public IP is not looked up again", async () => {
    const { initPowerButton, applyProxyStateObservation } = await import("./power-button");
    initPowerButton();
    const word = document.getElementById("status-word")!;
    applyProxyStateObservation(1, "stopped");
    const named = applyProxyStateObservation(2, "stopped", null, "Bridge stopped");
    expect(named).toEqual({ state: "disconnected", changed: false });
    expect(word.textContent).toBe("Bridge stopped");
    const answered = applyProxyStateObservation(3, "stopped");
    expect(answered).toEqual({ state: "disconnected", changed: false });
    expect(word.textContent).toBe("Disconnected");
  });

  it("names a bridge that did not answer after a failed connect", async () => {
    let rejectStart!: (reason: unknown) => void;
    const start = new Promise<never>((_, reject) => {
      rejectStart = reject;
    });
    invokeMock.mockReturnValueOnce(start);
    const { initPowerButton, applyProxyStateObservation, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("connecting");
    // The connect's own exchange found the bridge silent; the observation lands mid-connect.
    applyProxyStateObservation(4, "stopped", null, "Bridge not responding");
    expect(getConnectionState()).toBe("connecting");
    rejectStart("bridge not responding");
    await start.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("connection-failed");
    // The poll after the connect settles re-reports it.
    const { changed } = applyProxyStateObservation(4, "stopped", null, "Bridge not responding");
    expect(changed).toBe(true);
    expect(getConnectionState()).toBe("disconnected");
    expect(document.getElementById("status-word")!.textContent).toBe("Bridge not responding");
  });

  it("names a bridge that did not answer after a failed disconnect", async () => {
    let rejectStop!: (reason: unknown) => void;
    const stop = new Promise<never>((_, reject) => {
      rejectStop = reject;
    });
    const { initPowerButton, applyProxyStateObservation, getConnectionState } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(1, "connected");
    invokeMock.mockReturnValueOnce(stop);
    document.getElementById("power-btn")!.click();
    await flush();
    rejectStop("transport error");
    await stop.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("disconnection-failed");
    applyProxyStateObservation(2, "stopped", null, "Bridge stopped");
    expect(getConnectionState()).toBe("disconnected");
    expect(document.getElementById("status-word")!.textContent).toBe("Bridge stopped");
  });

  it("updateProxyStatus is a no-op when current state is a transition", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    await flush();
    // Now in `connecting`.
    const { changed } = updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    expect(changed).toBe(false);
    expect(getConnectionState()).toBe("connecting");
  });

  it("drops out-of-order observations (#462: poll and event interleave arbitrarily)", async () => {
    const { initPowerButton, applyProxyStateObservation, getConnectionState } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(2, "connected");
    expect(getConnectionState()).toBe("connected");
    // A poll response computed before the seq-2 commit arrives late:
    applyProxyStateObservation(1, "stopped");
    expect(getConnectionState()).toBe("connected");
  });

  it("event and poll share the seq gate", async () => {
    const { initPowerButton, applyProxyStateObservation, updateProxyStatus, getConnectionState } = await import(
      "./power-button"
    );
    initPowerButton();
    applyProxyStateObservation(3, "connected"); // proxy-state-changed event
    expect(getConnectionState()).toBe("connected");
    const { changed } = updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2 })); // stale poll
    expect(changed).toBe(false);
    expect(getConnectionState()).toBe("connected");
  });

  it("a same-seq re-observation does not clobber a failure cue", async () => {
    // After a failed stop the component shows `disconnection-failed`
    // while the bridge still reports the same (seq, connected)
    // observation. The seq gate keeps the failure cue visible until the
    // state actually CHANGES (a new seq), instead of repainting it to
    // plain `connected` on the next poll.
    let rejectStop!: (reason: unknown) => void;
    const stopPromise = new Promise<never>((_, reject) => {
      rejectStop = reject;
    });
    const { initPowerButton, applyProxyStateObservation, getConnectionState } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(3, "connected");
    expect(getConnectionState()).toBe("connected");

    invokeMock.mockReturnValueOnce(stopPromise);
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("disconnecting");
    rejectStop("teardown wedged");
    await stopPromise.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("disconnection-failed");

    // The next poll re-reports the unchanged truth (still seq 3, still
    // running) — it must not erase the failure cue.
    applyProxyStateObservation(3, "connected");
    expect(getConnectionState()).toBe("disconnection-failed");
  });

  it("reconciles an escaped cancelling-state when a mid-transition observation's seq is later re-seen (#471)", async () => {
    invokeMock.mockReturnValue(new Promise(() => {})); // start_proxy + cancel_proxy both hang
    const { initPowerButton, applyProxyStateObservation, getConnectionState } = await import("./power-button");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click(); // disconnected → connecting (start_proxy hangs)
    await flush();
    expect(getConnectionState()).toBe("connecting");
    btn.click(); // connecting → cancelling (cancel_proxy hangs)
    await flush();
    expect(getConnectionState()).toBe("cancelling");

    // The bridge completed the start while the UI is wedged in `cancelling`; a
    // poll lands carrying the now-running truth (seq 5). It must NOT consume the
    // seq mid-transition, or the post-escape observation below could never
    // reconcile (the backend bumps seq only on a CHANGE, so the same
    // truth never re-arrives with a newer seq).
    applyProxyStateObservation(5, "connected");
    expect(getConnectionState()).toBe("cancelling"); // mid-transition: not applied

    btn.click(); // cancelling → disconnected (user escapes the wedge)
    await flush();
    expect(getConnectionState()).toBe("disconnected");

    // The same committed truth re-arrives at the same seq: it must reconcile the
    // escaped state to the real tunnel status, not be dropped as seen.
    const { changed } = applyProxyStateObservation(5, "connected");
    expect(changed).toBe(true);
    expect(getConnectionState()).toBe("connected");
  });

  it("click from `connection-failed` starts a fresh connect (retry path)", async () => {
    // `connection-failed` has no public setter — it is only ever reached
    // by a `start_proxy` rejection on the connect path (the catch arm in
    // toggleFromIdle: disconnected → connecting → connection-failed). So
    // we drive the genuine failure first, then exercise the retry click,
    // rather than synthesizing the state with a back-door setter that
    // would bypass the production transition.
    //
    // First click: start_proxy rejects → the component lands in
    // `connection-failed`. We hold the rejecting promise ourselves so we
    // can await its settlement deterministically (no timeout-bounded poll).
    let rejectStart!: (reason: unknown) => void;
    const firstStart = new Promise<never>((_, reject) => {
      rejectStart = reject;
    });
    invokeMock.mockReturnValueOnce(firstStart);
    const { initPowerButton, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    // Synchronous prelude ran: setState("connecting"), then parked on the
    // `await invoke("start_proxy")`.
    await flush();
    expect(getConnectionState()).toBe("connecting");

    // Reject the in-flight start_proxy and wait for the production catch
    // arm (which is registered ahead of this awaited continuation) to run
    // setState("connection-failed"). Awaiting the same settled promise is
    // a deterministic rendezvous, not a sleep.
    rejectStart("connect failed");
    await firstStart.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("connection-failed");

    // The first start_proxy attempt happened and failed; clear the call
    // log so the retry assertion sees only the retry's invoke.
    invokeMock.mockReset();
    // Retry click: `connection-failed` is an idle state with
    // `isEffectivelyOn` false → goingToConnect is true → a fresh Start is
    // attempted. The second start_proxy never resolves so the component
    // parks in `connecting`.
    invokeMock.mockReturnValue(new Promise(() => {}));
    document.getElementById("power-btn")!.click();
    await flush();

    expect(getConnectionState()).toBe("connecting");
    // The retry fired start_proxy (a fresh connect), not cancel_proxy.
    const startCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === "start_proxy");
    expect(startCalls).toHaveLength(1);
    const cancelCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === "cancel_proxy");
    expect(cancelCalls).toHaveLength(0);
  });

  it("click from `disconnection-failed` starts a stop (isEffectivelyOn returns true)", async () => {
    // `disconnection-failed` is the failed-stop idle state. The proxy
    // is still up. `isEffectivelyOn` returns true → goingToConnect
    // is false → the next click attempts another Stop.
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    // Drive to connected first via polling.
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    expect(getConnectionState()).toBe("connected");
    document.getElementById("power-btn")!.click();
    await flush();
    // From connected, the click triggers a Stop (goingToConnect = false).
    expect(getConnectionState()).toBe("disconnecting");
  });

  // Death-error toast: exactly once on a genuine connected->stopped
  // transition that carries a reason, fed by BOTH the poll and the event.
  it("toasts once on a death (connected -> disconnected carrying an error)", async () => {
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2, error: "proxy task exited unexpectedly" }));
    expect(showToastMock).toHaveBeenCalledTimes(1);
    expect(showToastMock).toHaveBeenCalledWith("proxy task exited unexpectedly", "error");
  });

  // Wedged update cutover: the GUI-set failure sentinel arrives as the `error`
  // on a connected -> disconnected observation and must surface as a toast
  // exactly like a bridge death reason. This tests the PLUMBING (the string is
  // passed through unchanged), so it uses a local error, not the Rust constant.
  it("toasts the wedged-cutover error on a connected -> disconnected observation", async () => {
    const err = "test update-failed message";
    const { initPowerButton, applyProxyStateObservation } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(1, "connected"); // connected
    applyProxyStateObservation(2, "stopped", err); // driver died mid-cutover
    expect(showToastMock).toHaveBeenCalledTimes(1);
    expect(showToastMock).toHaveBeenCalledWith(err, "error");
  });

  it("does not re-toast on a re-observation of the same death (frozen seq)", async () => {
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2, error: "boom" }));
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2, error: "boom" }));
    expect(showToastMock).toHaveBeenCalledTimes(1);
  });

  it("toasts when the death is seen only via the event (tray reconciler committed it)", async () => {
    const { initPowerButton, applyProxyStateObservation } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(1, "connected"); // connected, observed via event
    applyProxyStateObservation(2, "stopped", "proxy task exited unexpectedly"); // death via event
    expect(showToastMock).toHaveBeenCalledTimes(1);
    expect(showToastMock).toHaveBeenCalledWith("proxy task exited unexpectedly", "error");
  });

  it("does not double-toast when the event wins then the poll re-reports", async () => {
    const { initPowerButton, applyProxyStateObservation, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(1, "connected");
    applyProxyStateObservation(2, "stopped", "boom"); // event applies the death
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2, error: "boom" })); // poll re-reports
    expect(showToastMock).toHaveBeenCalledTimes(1);
  });

  it("does not toast on a clean stop (error null)", async () => {
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2, error: null }));
    expect(showToastMock).not.toHaveBeenCalled();
  });

  it("does not toast on startup into an already-dead bridge (no transition)", async () => {
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton(); // starts 'disconnected'
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 0, error: "proxy task exited unexpectedly" }));
    expect(showToastMock).not.toHaveBeenCalled();
  });

  it("does not toast on a stop observed while in a transition state", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click(); // -> connecting (transition)
    await flush();
    expect(getConnectionState()).toBe("connecting");
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 5, error: "boom" }));
    expect(showToastMock).not.toHaveBeenCalled();
    expect(getConnectionState()).toBe("connecting");
  });

  it("toasts on disconnection-failed -> disconnected with an error (a failed-stop proxy then dies)", async () => {
    // disconnection-failed is an "on" state (proxy still up after a failed
    // stop). If it then dies, the transition into disconnected is a genuine
    // death and must toast.
    let rejectStop!: (reason: unknown) => void;
    const stopPromise = new Promise<never>((_, reject) => {
      rejectStop = reject;
    });
    const { initPowerButton, applyProxyStateObservation, updateProxyStatus, getConnectionState } = await import(
      "./power-button"
    );
    initPowerButton();
    applyProxyStateObservation(3, "connected");
    invokeMock.mockReturnValueOnce(stopPromise);
    document.getElementById("power-btn")!.click(); // -> disconnecting
    await flush();
    rejectStop("teardown wedged");
    await stopPromise.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("disconnection-failed");
    showToastMock.mockClear();

    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 4, error: "proxy task exited unexpectedly" }));
    expect(showToastMock).toHaveBeenCalledTimes(1);
    expect(showToastMock).toHaveBeenCalledWith("proxy task exited unexpectedly", "error");
  });

  it("does not toast on connection-failed -> disconnected with an error (wasOn gate)", async () => {
    // Drive the genuine `connection-failed` via a rejected start (no back-door
    // setter), then a poll observes a stop carrying an error. Because
    // the prior state was OFF (connection-failed), this is not a death and
    // must not toast.
    let rejectStart!: (reason: unknown) => void;
    const firstStart = new Promise<never>((_, reject) => {
      rejectStart = reject;
    });
    invokeMock.mockReturnValueOnce(firstStart);
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    document.getElementById("power-btn")!.click();
    await flush();
    rejectStart("connect failed");
    await firstStart.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("connection-failed");

    // The toggle flow already toasted the start failure; isolate the assertion
    // to whether the subsequent poll observation toasts (it must not).
    showToastMock.mockClear();
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 7, error: "stale reason" }));
    expect(showToastMock).not.toHaveBeenCalled();
  });
});

describe("power-button wedge escape (#471)", () => {
  it("cancel_proxy rejection keeps cancelling and lets the start outcome honor the cancel", async () => {
    // A cancel transport failure is logged only — it must not change state or
    // toast. The pending start owns the outcome: here it races to success, so
    // the cancel-race arm fires a follow-up stop (cancel honored → disconnected).
    let resolveStart!: (v: string) => void;
    const startP = new Promise<string>((res) => {
      resolveStart = res;
    });
    let rejectCancel!: (e: unknown) => void;
    const cancelP = new Promise<never>((_, rej) => {
      rejectCancel = rej;
    });
    const proxyCalls: string[] = [];
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") {
        proxyCalls.push(cmd);
        return startP;
      }
      if (cmd === "stop_proxy") {
        proxyCalls.push(cmd);
        return Promise.resolve("stopped");
      }
      if (cmd === "cancel_proxy") return cancelP;
      return Promise.resolve();
    });
    const { initPowerButton, getConnectionState } = await import("./power-button");
    const toast = await import("./toast");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click();
    await flush();
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("cancelling");

    // cancel_proxy rejects — no state change, no toast.
    rejectCancel("bridge unreachable");
    await cancelP.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("cancelling");
    expect(toast.showToast).not.toHaveBeenCalled();

    // The start raced to success → the cancel-race arm honors the cancel.
    resolveStart("running");
    await startP;
    await flush();
    expect(getConnectionState()).toBe("disconnected");
    expect(proxyCalls).toEqual(["start_proxy", "stop_proxy"]);
    expect(toast.showToast).not.toHaveBeenCalled();
  });

  it("cancel rejection then a start failure lands connection-failed with a single toast", async () => {
    let rejectStart!: (e: unknown) => void;
    const startP = new Promise<never>((_, rej) => {
      rejectStart = rej;
    });
    let rejectCancel!: (e: unknown) => void;
    const cancelP = new Promise<never>((_, rej) => {
      rejectCancel = rej;
    });
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return startP;
      if (cmd === "cancel_proxy") return cancelP;
      return Promise.resolve();
    });
    const { initPowerButton, getConnectionState } = await import("./power-button");
    const toast = await import("./toast");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click();
    await flush();
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("cancelling");

    rejectCancel("unreachable");
    await cancelP.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("cancelling");
    expect(toast.showToast).not.toHaveBeenCalled();

    // The start then fails — the connect's own catch resolves it, one toast.
    rejectStart("forwarder self-test failed");
    await startP.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("connection-failed");
    expect(toast.showToast).toHaveBeenCalledTimes(1);
    expect(toast.showToast).toHaveBeenCalledWith("forwarder self-test failed", "error");
  });

  it("after a cancel rejection, cancelling stays click-escapable", async () => {
    let rejectCancel!: (e: unknown) => void;
    const cancelP = new Promise<never>((_, rej) => {
      rejectCancel = rej;
    });
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return new Promise(() => {}); // hangs
      if (cmd === "cancel_proxy") return cancelP;
      return Promise.resolve();
    });
    const { initPowerButton, getConnectionState } = await import("./power-button");
    const toast = await import("./toast");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click();
    await flush();
    btn.click();
    await flush();
    rejectCancel("unreachable");
    await cancelP.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("cancelling");
    expect(toast.showToast).not.toHaveBeenCalled();

    // The start hangs; the user clicks to escape.
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("disconnected");
    expect(toast.showToast).toHaveBeenCalledWith(
      "Cancelling is taking too long. The connection may still come up — try again.",
      "error",
    );
  });

  it("a click escapes a wedged cancelling; the late start is fenced, then the gate reconciles", async () => {
    let resolveStart!: (v: string) => void;
    const startP = new Promise<string>((res) => {
      resolveStart = res;
    });
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return startP;
      if (cmd === "cancel_proxy") return new Promise(() => {}); // cancel hangs too
      return Promise.resolve();
    });
    const { initPowerButton, getConnectionState, applyProxyStateObservation } = await import("./power-button");
    const toast = await import("./toast");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click();
    await flush();
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("cancelling");
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("disconnected");
    expect(toast.showToast).toHaveBeenCalledWith(
      "Cancelling is taking too long. The connection may still come up — try again.",
      "error",
    );

    // The wedged start finally resolves running — fenced, no state change.
    resolveStart("running");
    await startP;
    await flush();
    expect(getConnectionState()).toBe("disconnected");

    // The authoritative observation reconciles the now-idle state to the truth.
    applyProxyStateObservation(1, "connected");
    expect(getConnectionState()).toBe("connected");
  });

  it("a click escapes a wedged disconnecting; the late stop is fenced, then the gate reconciles", async () => {
    let resolveStop!: (v: string) => void;
    const stopP = new Promise<string>((res) => {
      resolveStop = res;
    });
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "stop_proxy") return stopP;
      return Promise.resolve();
    });
    const { initPowerButton, getConnectionState, updateProxyStatus, applyProxyStateObservation } = await import(
      "./power-button"
    );
    const toast = await import("./toast");
    initPowerButton();
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    expect(getConnectionState()).toBe("connected");
    const btn = document.getElementById("power-btn")!;
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("disconnecting");
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("disconnection-failed");
    expect(toast.showToast).toHaveBeenCalledWith(
      "Disconnecting is taking too long. The proxy may still be active — try again.",
      "error",
    );

    // The wedged stop finally resolves stopped — fenced, no state change.
    resolveStop("stopped");
    await stopP;
    await flush();
    expect(getConnectionState()).toBe("disconnection-failed");

    // Bridge eventually reports stopped (new seq) — the gate reconciles.
    applyProxyStateObservation(2, "stopped");
    expect(getConnectionState()).toBe("disconnected");
  });

  it("a cancel rejection that lands after the state left cancelling does not clobber", async () => {
    let resolveStart!: (v: string) => void;
    const startP = new Promise<string>((res) => {
      resolveStart = res;
    });
    let resolveStop!: (v: string) => void;
    const stopP = new Promise<string>((res) => {
      resolveStop = res;
    });
    let rejectCancel!: (e: unknown) => void;
    const cancelP = new Promise<never>((_, rej) => {
      rejectCancel = rej;
    });
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "start_proxy") return startP;
      if (cmd === "stop_proxy") return stopP;
      if (cmd === "cancel_proxy") return cancelP;
      return Promise.resolve();
    });
    const { initPowerButton, getConnectionState } = await import("./power-button");
    initPowerButton();
    const btn = document.getElementById("power-btn")!;
    btn.click();
    await flush();
    btn.click();
    await flush();
    expect(getConnectionState()).toBe("cancelling");

    // Start succeeded at the bridge → the cancel-race arm fires a follow-up stop.
    resolveStart("running");
    await startP;
    await flush();
    expect(getConnectionState()).toBe("disconnecting");
    resolveStop("stopped");
    await stopP;
    await flush();
    expect(getConnectionState()).toBe("disconnected");

    // The cancel now rejects — the guard suppresses any revert.
    rejectCancel("late");
    await cancelP.catch(() => {});
    await flush();
    expect(getConnectionState()).toBe("disconnected");
  });
});

describe("Disconnect with a block in force and no connection", () => {
  const button = () => document.getElementById("disconnect-btn") as HTMLButtonElement;
  const blocked = (seq: number) => fullStatus({ state: "stopped", state_seq: seq, block_in_force: true });

  /// A dashboard that shows a blocked host, and a Disconnect whose outcome the test decides.
  async function pressed() {
    const module = await import("./power-button");
    module.initPowerButton();
    module.updateProxyStatus(blocked(1));
    let resolve!: (outcome: ToggleOutcome) => void;
    const stop = new Promise<ToggleOutcome>((res) => {
      resolve = res;
    });
    invokeMock.mockReturnValue(stop);
    button().click();
    await flush();
    return { ...module, stop, resolve };
  }

  it.each([
    ["stopped", true, true],
    ["stopped", false, false],
    ["connected", true, false],
    ["connected", false, false],
    ["connecting", true, false],
    ["disconnecting", true, false],
  ] as const)("%s, blocked %s: offered is %s", async (state, block_in_force, offered) => {
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(fullStatus({ state, state_seq: 1, block_in_force }));
    expect(button().hidden).toBe(!offered);
  });

  it("is offered from an event as from a poll", async () => {
    const { initPowerButton, applyProxyStateObservation } = await import("./power-button");
    initPowerButton();
    applyProxyStateObservation(1, "stopped", null, null, true);
    expect(button().hidden).toBe(false);
    applyProxyStateObservation(2, "stopped", null, null, false);
    expect(button().hidden).toBe(true);
  });

  it("ignores an older observation that arrives during a disconnect", async () => {
    const { updateProxyStatus, applyProxyStateObservation } = await pressed();
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 4 }));
    applyProxyStateObservation(3, "stopped", null, null, true);
    document.getElementById("power-btn")!.click(); // leaves the hung disconnect
    expect(button().hidden).toBe(true);
  });

  it("disconnects, and goes away with the block", async () => {
    const { stop, resolve, updateProxyStatus, getConnectionState } = await pressed();
    expect(invokeMock.mock.calls).toEqual([["stop_proxy"]]);
    expect(getConnectionState()).toBe("disconnecting");
    expect(button().hidden).toBe(true);

    // The backend reports the lifted block before the command returns.
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2 }));
    resolve("stopped");
    await stop;
    await flush();
    expect(getConnectionState()).toBe("disconnected");
    expect(button().hidden).toBe(true);
  });

  it("stays offered with the reason shown when the block could not be lifted", async () => {
    const { stop, resolve, getConnectionState } = await pressed();
    resolve({ incomplete: "The network is still blocked. Choose Unblock Network." });
    await stop;
    await flush();
    expect(getConnectionState()).toBe("disconnected");
    expect(button().hidden).toBe(false);
    expect(showToastMock).toHaveBeenCalledWith("The network is still blocked. Choose Unblock Network.", "error");
  });

  it("ends the connection and says what stayed when a disconnect could not undo everything", async () => {
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    invokeMock.mockResolvedValueOnce({ incomplete: "Some network settings could not be put back." });
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("disconnected");
    expect(showToastMock.mock.calls).toEqual([["Some network settings could not be put back.", "error"]]);
  });

  it("never claims a connection when the user leaves a Disconnect that hangs", async () => {
    const { getConnectionState } = await pressed();
    document.getElementById("power-btn")!.click();
    expect(getConnectionState()).toBe("disconnected");
    expect(button().hidden).toBe(false);
    expect(showToastMock).toHaveBeenCalledTimes(1);
    expect(showToastMock).toHaveBeenCalledWith(
      "Disconnecting is taking too long. The network may still be blocked — try again.",
      "error",
    );
  });

  /// A dashboard whose connect failed over a blocked host.
  async function failedConnect() {
    let reject!: (reason: unknown) => void;
    const start = new Promise<string>((_, rej) => {
      reject = rej;
    });
    invokeMock.mockReturnValueOnce(start);
    const module = await import("./power-button");
    module.initPowerButton();
    document.getElementById("power-btn")!.click();
    module.updateProxyStatus(blocked(1));
    reject("connect failed");
    await start.catch(() => {});
    await flush();
    expect(module.getConnectionState()).toBe("connection-failed");
    expect(button().hidden).toBe(false);
    return module;
  }

  it("keeps saying that the connection failed when the disconnect after it fails", async () => {
    const { getConnectionState } = await failedConnect();
    invokeMock.mockRejectedValueOnce("the disconnect did not finish");
    button().click();
    expect(getConnectionState()).toBe("disconnecting");
    await flush();
    expect(getConnectionState()).toBe("connection-failed");
    expect(button().hidden).toBe(false);
  });

  it("keeps saying that the connection failed when the user leaves the disconnect after it", async () => {
    const { getConnectionState } = await failedConnect();
    invokeMock.mockReturnValueOnce(new Promise(() => {}));
    button().click();
    expect(getConnectionState()).toBe("disconnecting");
    document.getElementById("power-btn")!.click();
    expect(getConnectionState()).toBe("connection-failed");
    expect(button().hidden).toBe(false);
  });

  it("is not offered after a disconnect that failed: the power button disconnects", async () => {
    const { initPowerButton, updateProxyStatus, getConnectionState } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 1, block_in_force: true }));
    invokeMock.mockRejectedValueOnce("the disconnect did not finish");
    document.getElementById("power-btn")!.click();
    await flush();
    expect(getConnectionState()).toBe("disconnection-failed");
    expect(button().hidden).toBe(true);
  });

  it("leaves the power button to connect under the block", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { initPowerButton, updateProxyStatus } = await import("./power-button");
    initPowerButton();
    updateProxyStatus(blocked(1));
    document.getElementById("power-btn")!.click();
    await flush();
    expect(invokeMock.mock.calls.map(([cmd]) => cmd)).toEqual(["start_proxy"]);
  });
});

describe("A connect or disconnect that the bridge runs without this window having asked", () => {
  const word = () => document.getElementById("status-word")!;
  const button = () => document.getElementById("power-btn")!;

  async function shown(state: BridgeConnection) {
    const module = await import("./power-button");
    module.initPowerButton();
    module.updateProxyStatus(fullStatus({ state, state_seq: 1 }));
    return module;
  }

  it.each([
    ["stopped", "Disconnected", "power-btn off"],
    ["connecting", "Connecting...", "power-btn transitioning"],
    ["connected", "Connected", "power-btn on"],
    ["disconnecting", "Disconnecting...", "power-btn transitioning"],
  ] as const)("%s is shown as %s", async (state, text, className) => {
    await shown(state);
    expect(word().textContent).toBe(text);
    expect(button().className).toBe(className);
  });

  it("follows the connect at system startup to its end", async () => {
    const { updateProxyStatus } = await shown("connecting");
    updateProxyStatus(fullStatus({ state: "connected", state_seq: 2 }));
    expect(word().textContent).toBe("Connected");
  });

  it.each([
    ["connecting", "stop_proxy", "bridge-connecting"],
    ["disconnecting", "start_proxy", "connection-failed"],
  ] as const)(
    "a click while %s asks for %s, and its failure claims no more than was known",
    async (state, command, after) => {
      const { getConnectionState } = await shown(state);
      vi.spyOn(console, "error").mockImplementation(() => {});
      invokeMock.mockRejectedValueOnce("no");
      button().click();
      await flush();
      await flush();
      expect(invokeMock.mock.calls.map(([c]) => c)).toEqual([command]);
      expect(getConnectionState()).toBe<IdleState>(after);
    },
  );

  it("a click while this app disconnects from elsewhere joins that disconnect", async () => {
    const { updateProxyStatus, getConnectionState } = await shown("connected");
    updateProxyStatus(fullStatus({ state: "disconnecting", own_disconnect: true, state_seq: 2 }));
    expect(word().textContent).toBe("Disconnecting...");
    invokeMock.mockReturnValue(new Promise(() => {}));
    button().click();
    await flush();
    expect(invokeMock.mock.calls.map(([c]) => c)).toEqual(["stop_proxy"]);
    expect(getConnectionState()).toBe("disconnecting");
  });

  it("does not say that the proxy is stopped when the user leaves a disconnect it did not see begin", async () => {
    const { updateProxyStatus } = await shown("stopped");
    updateProxyStatus(fullStatus({ state: "disconnecting", own_disconnect: true, state_seq: 2 }));
    invokeMock.mockReturnValue(new Promise(() => {}));
    button().click();
    await flush();
    button().click();
    await flush();
    expect(showToastMock.mock.calls.at(-1)?.[0]).toContain("may still be active");
  });

  it.each(["stopped", "connecting", "connected", "disconnecting"] as const)(
    "a Status that says %s does not end this window's own connect",
    async (state) => {
      invokeMock.mockReturnValue(new Promise(() => {}));
      const { updateProxyStatus, getConnectionState } = await shown("stopped");
      button().click();
      await flush();
      updateProxyStatus(fullStatus({ state, state_seq: 2 }));
      expect(getConnectionState()).toBe("connecting");
      expect(word().textContent).toBe("Connecting...");
    },
  );

  it.each(["connecting", "disconnecting"] as const)(
    "keeps saying that this window's connect failed when a poll during it said %s",
    async (during) => {
      const { updateProxyStatus } = await shown("stopped");
      vi.spyOn(console, "error").mockImplementation(() => {});
      let fail!: (reason: string) => void;
      const start = new Promise<ToggleOutcome>((_, reject) => {
        fail = reject;
      });
      invokeMock.mockReturnValueOnce(start);
      button().click();
      await flush();
      updateProxyStatus(fullStatus({ state: during, state_seq: 2 }));
      fail("no");
      await flush();
      expect(word().textContent).toBe("Connection failed");

      for (const poll of [1, 2]) {
        updateProxyStatus(fullStatus({ state: "stopped", state_seq: 3 }));
        expect(word().textContent, `poll ${poll}`).toBe("Connection failed");
      }
      updateProxyStatus(fullStatus({ state: "connecting", state_seq: 4 }));
      updateProxyStatus(fullStatus({ state: "stopped", state_seq: 5 }));
      expect(word().textContent).toBe("Disconnected");
    },
  );

  /// This window's connect failed. The app answered so when its newest observation was `seq`.
  async function failedAt(seq: number) {
    const module = await shown("stopped");
    vi.spyOn(console, "error").mockImplementation(() => {});
    invokeMock.mockRejectedValueOnce({ message: "The server did not answer.", state_seq: seq });
    button().click();
    await flush();
    await flush();
    expect(word().textContent).toBe("Connection failed");
    return module;
  }

  it("a Disconnect or an Unblock made anywhere after a failed connect ends Connection failed", async () => {
    const { updateProxyStatus } = await failedAt(4);
    // The kill switch was turned on, say.
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 5, released_at: 3 }));
    expect(word().textContent).toBe("Connection failed");
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 6, released_at: 6 }));
    expect(word().textContent).toBe("Disconnected");
  });

  it("the event tells of the Disconnect as the poll does", async () => {
    const { applyProxyStateObservation } = await failedAt(4);
    applyProxyStateObservation(6, "stopped", null, null, false, 5);
    expect(word().textContent).toBe("Disconnected");
  });

  it("what was told before the connect failed does not end Connection failed when it arrives late", async () => {
    const { updateProxyStatus } = await failedAt(4);
    updateProxyStatus(fullStatus({ state: "connecting", state_seq: 3 }));
    expect(word().textContent).toBe("Connection failed");
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 4, released_at: 2 }));
    expect(word().textContent).toBe("Connection failed");
  });

  it("a click out of a cancel that hangs does not say that the connection failed", async () => {
    invokeMock.mockReturnValue(new Promise(() => {}));
    const { updateProxyStatus } = await shown("stopped");
    button().click();
    await flush();
    button().click();
    await flush();
    expect(word().textContent).toBe("Cancelling...");
    button().click();
    const escaped = word().textContent;
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2 }));
    expect([escaped, word().textContent]).toEqual(["Disconnected", "Disconnected"]);
  });

  it("names a death once, when the bridge begins to end the dead session", async () => {
    const { updateProxyStatus } = await shown("connected");
    updateProxyStatus(fullStatus({ state: "disconnecting", state_seq: 2, error: "boom" }));
    expect(showToastMock.mock.calls).toEqual([["boom", "error"]]);
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 3, error: "boom" }));
    expect(showToastMock).toHaveBeenCalledTimes(1);
  });
});

describe("A disconnect that the user has left", () => {
  const button = () => document.getElementById("power-btn")!;
  const sent = () => invokeMock.mock.calls.map(([cmd]) => cmd);

  /// The user has left the disconnect of a connection, which has not ended.
  async function left(before: BridgeConnection) {
    const module = await import("./power-button");
    module.initPowerButton();
    module.updateProxyStatus(fullStatus({ state: before, state_seq: 1 }));
    let end!: (outcome: ToggleOutcome) => void;
    const stop = new Promise<ToggleOutcome>((resolve) => {
      end = resolve;
    });
    invokeMock.mockReturnValue(stop);
    button().click();
    await flush();
    button().click();
    await flush();
    expect(sent()).toEqual(["stop_proxy"]);
    return { ...module, end };
  }

  const disconnecting = (state_seq: number) => fullStatus({ state: "disconnecting", own_disconnect: true, state_seq });

  it.each(["connected", "connecting"] as const)("is joined by the next click (%s before it)", async (before) => {
    const { updateProxyStatus, getConnectionState } = await left(before);
    updateProxyStatus(disconnecting(2));
    button().click();
    await flush();
    expect(sent()).toEqual(["stop_proxy", "stop_proxy"]);
    expect(getConnectionState()).toBe("disconnecting");
  });

  it("is joined though the app has said since that nothing is connected", async () => {
    const { updateProxyStatus } = await left("connected");
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 2 }));
    button().click();
    await flush();
    expect(sent()).toEqual(["stop_proxy", "stop_proxy"]);
  });

  it("is joined after the page heard of it while it still waited", async () => {
    const module = await import("./power-button");
    module.initPowerButton();
    module.updateProxyStatus(fullStatus({ state: "connected", state_seq: 1 }));
    invokeMock.mockReturnValue(new Promise(() => {}));
    button().click();
    await flush();
    module.updateProxyStatus(disconnecting(2));
    button().click();
    await flush();
    button().click();
    await flush();
    expect(sent()).toEqual(["stop_proxy", "stop_proxy"]);
  });

  it("leaves the next click to connect once it has ended", async () => {
    const { updateProxyStatus, end } = await left("connected");
    updateProxyStatus(disconnecting(2));
    end("stopped");
    await flush();
    await flush();
    updateProxyStatus(fullStatus({ state: "stopped", state_seq: 3 }));
    button().click();
    await flush();
    await flush();
    expect(sent()).toEqual(["stop_proxy", "start_proxy"]);
  });
});
