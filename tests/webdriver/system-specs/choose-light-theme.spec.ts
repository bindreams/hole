// Chooses the light theme from the dashboard of Hole 0.7.2, as a person does. Only the installed-lane update test runs
// it (`--suite choose-light-theme`).

import { expectAnswerOf, expectedAnswer } from "../app-answer";

describe("The theme in Hole 0.7.2", () => {
  it("is light once chosen", async () => {
    await expectAnswerOf(browser, "save_config");
    await $("#select-theme").click();
    await $('#menu-theme [data-value="light"]').click();
    expect(await expectedAnswer(browser)).toMatchObject({ ok: true });
  });
});
