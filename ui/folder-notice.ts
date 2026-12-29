// The notice that the service had to repair its own folders. It has no close button: it goes when the service has started
// again and found nothing to repair.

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
