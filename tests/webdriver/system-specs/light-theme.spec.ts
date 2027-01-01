// The dashboard of a person who chose the light theme. Only the installed-lane update test runs it
// (`--suite light-theme`).

import { execute } from "../ui-ready";

describe("The theme", () => {
  it("is the light one", async () => {
    const shown = await execute<string | undefined>(browser, () => document.documentElement.dataset.theme);
    expect({ shown, setting: await $("#select-theme").getText() }).toEqual({ shown: "light", setting: "Light" });
  });
});
