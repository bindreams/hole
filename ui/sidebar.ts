// Sidebar orchestration. Wires each per-concern module's init function
// and re-exports the public surface for main.ts. The power button,
// graph, stats, IP display, diagnostics, and version footer each live
// in their own modules.

import { initCapabilities, setCapabilityFlags } from "./capabilities";
import { initDiagnostics, updateDiagnostics } from "./diagnostics";
import { initGraph, pushGraphData, renderGraph } from "./graph";
import { initIpDisplay, startPublicIpAutoRefresh, updatePublicIp } from "./ip-display";
import { initPowerButton, applySnapshot as showConnection } from "./power-button";
import { initStats, updateStats } from "./stats";
import type { Metrics, Snapshot } from "./types";
import { initVersion } from "./version";

/**
 * Shows what the app says of the connection, unless something newer is shown. Every snapshot comes through here. What a bridge that does not answer last said
 * of its traffic and its network is not known to hold, and its next answer may never come.
 */
export function applySnapshot(next: Snapshot): void {
  if (!showConnection(next) || next.bridge_notice === null) return;
  updateMetrics({ bytes_in: 0, bytes_out: 0, speed_in_bps: 0, speed_out_bps: 0, uptime_secs: 0 });
  updateDiagnostics({
    app: "ok",
    bridge: "unknown",
    network: "unknown",
    vpn_server: "unknown",
    internet: "unknown",
  });
  setCapabilityFlags(null, null, false);
}

/** Update the throughput graph + stats from a periodic metrics poll. */
export function updateMetrics(metrics: Metrics): void {
  pushGraphData(metrics.speed_in_bps, metrics.speed_out_bps);
  renderGraph();
  updateStats(metrics);
}

/** Initialize all sidebar sub-modules. */
export function initSidebar(): void {
  initVersion();
  initPowerButton(applySnapshot);
  initIpDisplay();
  initGraph();
  initStats();
  initDiagnostics();
  initCapabilities();
}

// Public re-exports for main.ts and other consumers.
export { setCapabilityFlags, startPublicIpAutoRefresh, updateDiagnostics, updatePublicIp };
