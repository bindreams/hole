// @vitest-environment jsdom
import { beforeEach, describe, expect, it } from "vitest";
import { setFolderRepair } from "./folder-notice";

describe("the notice of a repaired folder", () => {
  const notice = () => document.getElementById("folder-notice")!;

  beforeEach(() => {
    document.body.innerHTML = '<p id="folder-notice" hidden></p>';
  });

  it("says that the settings were kept, and what to check", () => {
    setFolderRepair("permissions");
    expect(notice().hidden).toBe(false);
    expect(notice().textContent).toMatch(/kept your settings.*servers and the filter rules/);
  });

  it("does not say that the settings were kept when a link was removed", () => {
    setFolderRepair("link_removed");
    expect(notice().hidden).toBe(false);
    expect(notice().textContent).not.toContain("kept");
  });

  it("says that there is no log, and what to do", () => {
    setFolderRepair("log_folder_unusable");
    expect(notice().hidden).toBe(false);
    expect(notice().textContent).toMatch(/without a log.*delete that folder.*restart the computer/);
  });

  it("goes with a service that repaired nothing, and stays while the bridge does not answer", () => {
    setFolderRepair("permissions");
    setFolderRepair(null);
    expect(notice().hidden).toBe(false);
    setFolderRepair("none");
    expect(notice().hidden).toBe(true);
  });
});
