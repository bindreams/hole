// The app's answer to a command the page sends it, for a control whose page shows nothing when the app is done.

import { execute, executeAsync } from "./ui-ready";

/** What the app answered: the command's value, or why it failed. */
export interface Answer {
  ok: boolean;
  value: unknown;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__: {
      convertFileSrc: (path: string, protocol: string) => string;
      callbacks: Map<number, (value: unknown) => void>;
    };
    __holeExpectedAnswer?: Promise<Answer>;
  }
}

/// Listen for the answer to the next `command` the page sends. Tauri sends a command as a `fetch` to the URL
/// `convertFileSrc` gives it, whose headers name the two callbacks that hand the page its answer.
export async function expectAnswerOf(browser: WebdriverIO.Browser, command: string): Promise<void> {
  await execute<void, [string]>(
    browser,
    (command) => {
      const send = window.fetch;
      const { callbacks, convertFileSrc } = window.__TAURI_INTERNALS__;
      const url = convertFileSrc(command, "ipc");
      window.__holeExpectedAnswer = new Promise((resolve) => {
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
    },
    command,
  );
}

/// The answer `expectAnswerOf` listens for, once the page has it.
export function expectedAnswer(browser: WebdriverIO.Browser): Promise<Answer> {
  return executeAsync<Answer>(browser, (done) => {
    void window.__holeExpectedAnswer!.then(done);
  });
}
