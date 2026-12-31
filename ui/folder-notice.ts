// The notice of what was wrong with the service's own folders when it started. It goes when the service has started again
// and found nothing wrong.

import type { FolderRepair } from "./types";

function textFor(repair: FolderRepair): string | null {
  switch (repair) {
    case "none":
      return null;
    case "permissions":
      return (
        "Other accounts on this computer could change Hole's folder. Hole closed the folder to them and kept your " +
        "settings. Check that the servers and the filter rules are yours, then restart the computer."
      );
    case "link_removed":
      return (
        "Hole's folder had been replaced by a link to another place. Hole removed the link and made its folder again. " +
        "Check your settings: some may be missing."
      );
    case "log_folder_unusable":
      return (
        "Hole cannot use its log folder, so it runs without a log. To fix this, delete that folder and restart the " +
        "computer."
      );
  }
}

/** Show what the last answer of the bridge says. `null` (it gave none) changes nothing. */
export function setFolderRepair(repair: FolderRepair | null) {
  if (repair === null) return;
  const notice = document.getElementById("folder-notice")!;
  const text = textFor(repair);
  if (notice.textContent !== (text ?? "")) notice.textContent = text ?? "";
  notice.hidden = text === null;
}
