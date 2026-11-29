// Turns Start at Login on from the dashboard's toggle, as a person does. It changes what the machine starts at
// sign-in, so it is not among `specs/`: only the installed-lane uninstall test runs it (`--suite start-on-login`),
// and that test reads the registry and uninstalls.

import { execute, executeAsync } from "../ui-ready";

const TOGGLE = "#toggle-start-on-login";

declare global {
  interface Window {
    __holeToggleWrites?: number;
    __holeToggleSettled?: () => void;
  }
}

describe("Start at Login", () => {
  it("turns on from the dashboard's toggle", async () => {
    const toggle = await $(TOGGLE);
    expect(await toggle.getAttribute("aria-checked")).toBe("false");

    // The toggle writes `aria-checked` at once on a click, then again with what `set_autostart` returned; a failure
    // writes the old state back and shows an error toast. The dashboard also re-reads the OS state when its window
    // gains focus, which the click can cause, and that read can land before the write. So the call has returned once
    // `aria-checked` has been written twice and reads "true", or once an error toast is up. Counted from before the
    // click.
    await execute<void, [string]>(
      browser,
      (selector) => {
        const el = document.querySelector(selector)!;
        window.__holeToggleWrites = 0;
        new MutationObserver((records) => {
          window.__holeToggleWrites = (window.__holeToggleWrites ?? 0) + records.length;
          const answered = window.__holeToggleWrites >= 2 && el.getAttribute("aria-checked") === "true";
          if (answered || document.querySelector(".toast-error")) window.__holeToggleSettled?.();
        }).observe(el, { attributes: true, attributeFilter: ["aria-checked"] });
      },
      TOGGLE,
    );
    await toggle.click();
    const settled = await executeAsync<{ checked: string | null; toast: string | null }>(browser, (done) => {
      const report = () =>
        done({
          checked: document.querySelector("#toggle-start-on-login")!.getAttribute("aria-checked"),
          toast: document.querySelector(".toast-error")?.textContent ?? null,
        });
      const el = document.querySelector("#toggle-start-on-login")!;
      const answered = (window.__holeToggleWrites ?? 0) >= 2 && el.getAttribute("aria-checked") === "true";
      if (answered || document.querySelector(".toast-error")) report();
      else window.__holeToggleSettled = report;
    });

    expect(settled).toEqual({ checked: "true", toast: null });
  });
});
