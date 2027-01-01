// Turns Start at Login on from the dashboard's toggle, as a person does. It changes what the machine starts at
// sign-in, so it is not among `specs/`: only the installed-lane uninstall test runs it (`--suite start-on-login`),
// and that test reads the registry and uninstalls.

import { expectAnswerOf, expectedAnswer } from "../app-answer";
import { execute } from "../ui-ready";

describe("Start at Login", () => {
  it("turns on from the dashboard's toggle", async () => {
    const toggle = await $("#toggle-start-on-login");

    // The toggle reads "on" from the click, before Windows was asked, so nothing on the page tells when it is done. The
    // answer, the state Windows now has, does.
    await expectAnswerOf(browser, "set_autostart");
    await toggle.click();
    const answer = await expectedAnswer(browser);

    // The page acts on its answer in promise reactions alone, and those all run before the next WebDriver command.
    const failures = await execute<(string | null)[]>(browser, () =>
      Array.from(document.querySelectorAll(".toast-error"), (toast) => toast.textContent),
    );
    expect({ answer, failures }).toEqual({ answer: { ok: true, value: true }, failures: [] });
  });
});
