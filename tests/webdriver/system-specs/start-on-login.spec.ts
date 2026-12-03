// Turns Start at Login on from the dashboard's toggle, as a person does. It changes what the machine starts at
// sign-in, so it is not among `specs/`: only the installed-lane uninstall test runs it (`--suite start-on-login`),
// and that test reads the registry and uninstalls.

import { execute, executeAsync } from "../ui-ready";

const TOGGLE = "#toggle-start-on-login";

/** What the bridge side of the app answered `set_autostart`: the state Windows now has, or why it failed. */
interface Answer {
  ok: boolean;
  body: string;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__: { convertFileSrc: (path: string, protocol: string) => string };
    __holeSetAutostart?: Promise<Answer>;
  }
}

describe("Start at Login", () => {
  it("turns on from the dashboard's toggle", async () => {
    const toggle = await $(TOGGLE);
    expect(await toggle.getAttribute("aria-checked")).toBe("false");

    // The toggle reads "on" from the click, before Windows was asked, so nothing on the page tells when it is done.
    // `set_autostart` itself does: Tauri sends a command as a `fetch` to the URL `convertFileSrc` gives it.
    await execute<void>(browser, () => {
      const send = window.fetch;
      const url = window.__TAURI_INTERNALS__.convertFileSrc("set_autostart", "ipc");
      window.__holeSetAutostart = new Promise((resolve) => {
        window.fetch = (input, init) => {
          const response = send(input, init);
          if (input === url) {
            window.fetch = send;
            resolve(
              response.then(
                async (r) => ({ ok: r.headers.get("Tauri-Response") === "ok", body: await r.clone().text() }),
                (e) => ({ ok: false, body: String(e) }),
              ),
            );
          }
          return response;
        };
      });
    });
    await toggle.click();
    const answer = await executeAsync<Answer>(browser, (done) => {
      void window.__holeSetAutostart!.then(done);
    });

    expect(answer).toEqual({ ok: true, body: "true" });
  });
});
