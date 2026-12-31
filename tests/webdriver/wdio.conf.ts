import { type ChildProcess, spawn } from "node:child_process";
import path from "node:path";

let tauriDriver: ChildProcess;

export const config: WebdriverIO.Config = {
  runner: "local",
  // tauri-driver listens on 127.0.0.1:4444 (its default). wdio MUST know
  // this — without `hostname`+`port`, it tries to spawn a real browser
  // session and fails with "No browserName defined in capabilities".
  hostname: "127.0.0.1",
  port: 4444,
  specs: ["./specs/**/*.spec.ts"],
  // Specs that change the machine, run only when named (`--suite <name>`) by a test that undoes the change.
  suites: {
    "start-on-login": ["./system-specs/start-on-login.spec.ts"],
    "choose-light-theme": ["./system-specs/choose-light-theme.spec.ts"],
    "light-theme": ["./system-specs/light-theme.spec.ts"],
  },
  maxInstances: 1,
  capabilities: [
    {
      "tauri:options": {
        application: process.env.HOLE_TEST_APP_PATH ?? path.resolve(__dirname, "../../target/release/hole.exe"),
      },
    } as any,
  ],
  framework: "mocha",
  mochaOpts: {
    ui: "bdd",
    // The UI-readiness gate. A Mocha root hook, not wdio's `before` hook —
    // see root-hooks.ts. Both of its steps are rendezvous: the WebDriver
    // navigate returns on document-complete, and `__holeUiReady` resolves
    // off the page's own init promise.
    require: [path.join(__dirname, "root-hooks.ts")],
    // Framework-level failure bound, covering WebView2-itself-broken — an
    // external-event-might-never-happen scenario, not the synchronization.
    timeout: 30000,
  },
  reporters: ["spec"],

  onPrepare() {
    // Discard tauri-driver's stdio — keeping the pipes open would block
    // tauri-driver if it ever writes more than the pipe buffer holds
    // without anyone reading. The WDIO/Mocha output already
    // covers the test side; tauri-driver itself is rarely the failing
    // piece.
    tauriDriver = spawn("tauri-driver", [], { stdio: "ignore" });
  },

  onComplete() {
    tauriDriver?.kill();
  },
};
