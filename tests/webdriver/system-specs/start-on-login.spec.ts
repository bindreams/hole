// Turns Start at Login on from the dashboard's toggle, as a person does. It changes what the machine starts at
// sign-in, so it is not among `specs/`: only the installed-lane uninstall test runs it (`--suite start-on-login`),
// and that test reads the registry and uninstalls.

import { execute, executeAsync } from "../ui-ready";

/** What the app answered `set_autostart`: the state Windows now has, or why it failed. */
interface Answer {
  ok: boolean;
  value: unknown;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__: {
      convertFileSrc: (path: string, protocol: string) => string;
      callbacks: Map<number, (value: unknown) => void>;
    };
    __holeSetAutostart?: Promise<Answer>;
  }
}

describe("Start at Login", () => {
  it("turns on from the dashboard's toggle", async () => {
    const toggle = await $("#toggle-start-on-login");

    // The toggle reads "on" from the click, before Windows was asked, so nothing on the page tells when it is done.
    // `set_autostart` itself does: Tauri sends a command as a `fetch` to the URL `convertFileSrc` gives it, whose headers
    // name the two callbacks that hand the page its answer.
    await execute<void>(browser, () => {
      const send = window.fetch;
      const { callbacks, convertFileSrc } = window.__TAURI_INTERNALS__;
      const url = convertFileSrc("set_autostart", "ipc");
      window.__holeSetAutostart = new Promise((resolve) => {
        const tellAfterPage = (id: number, ok: boolean) => {
          const page = callbacks.get(id)!;
          callbacks.set(id, (value) => {
            page(value);
            resolve({ ok, value });
          });
        };
        window.fetch = (input, init) => {
          if (input === url) {
            window.fetch = send;
            const headers = new Headers(init?.headers);
            tellAfterPage(Number(headers.get("Tauri-Callback")), true);
            tellAfterPage(Number(headers.get("Tauri-Error")), false);
          }
          return send(input, init);
        };
      });
    });
    await toggle.click();
    const answer = await executeAsync<Answer>(browser, (done) => {
      void window.__holeSetAutostart!.then(done);
    });

    // The page acts on its answer in promise reactions alone, and those all run before the next WebDriver command.
    const failures = await execute<(string | null)[]>(browser, () =>
      Array.from(document.querySelectorAll(".toast-error"), (toast) => toast.textContent),
    );
    expect({ answer, failures }).toEqual({ answer: { ok: true, value: true }, failures: [] });
  });
});
