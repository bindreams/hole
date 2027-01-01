// Sidebar orchestration. Wires each per-concern module's init function
// and re-exports the public surface for main.ts. The power button,
// graph, stats, IP display, diagnostics, and version footer each live
// in their own modules.

import { initCapabilities, setCapabilityFlags as paintCapabilities } from "./capabilities";
import { initDiagnostics, updateDiagnostics as paintDiagnostics } from "./diagnostics";
import { initGraph, pushGraphData, renderGraph } from "./graph";
import { initIpDisplay, startPublicIpAutoRefresh, updatePublicIp } from "./ip-display";
import { initPowerButton } from "./power-button";
import { newestSnapshot, onSnapshot } from "./snapshot";
import { initStats, updateStats } from "./stats";
import type { DiagnosticsData, Metrics, Snapshot } from "./types";
import { initVersion } from "./version";

/// What a bridge that does not answer last said of its traffic and its network is not known to hold, whenever it arrives.
function isBridgeHeard(): boolean {
  return newestSnapshot().bridge_notice === null;
}

/// Clears the traffic figures and the dots while the bridge does not answer.
function clearOverSilence(next: Snapshot): void {
  if (next.bridge_notice === null) return;
  updateStats({ bytes_in: 0, bytes_out: 0, speed_in_bps: 0, speed_out_bps: 0, uptime_secs: 0 });
  paintDiagnostics({
    app: "ok",
    bridge: "unknown",
    network: "unknown",
    vpn_server: "unknown",
    internet: "unknown",
  });
  paintCapabilities(null, null, false);
}

/** Update the throughput graph + stats from a periodic metrics poll, unless the bridge does not answer by now. */
export function updateMetrics(metrics: Metrics): void {
  if (!isBridgeHeard()) return;
  pushGraphData(metrics.speed_in_bps, metrics.speed_out_bps);
  renderGraph();
  updateStats(metrics);
}

/** Call each second. While the bridge does not answer, a second without traffic passes on the graph. */
export function passSecondOnGraph(): void {
  if (isBridgeHeard()) return;
  pushGraphData(0, 0);
  renderGraph();
}

/** Repaint the diagnostics dots, from a poll's `data` unless the bridge does not answer by now. */
export function updateDiagnostics(data?: DiagnosticsData): void {
  paintDiagnostics(isBridgeHeard() ? data : undefined);
}

/** Update the capability dots from a status poll, unless the bridge does not answer by now. */
export function setCapabilityFlags(udp: boolean | null, ipv6: boolean | null, running: boolean): void {
  if (isBridgeHeard()) paintCapabilities(udp, ipv6, running);
}

/** Initialize all sidebar sub-modules. */
export function initSidebar(): void {
  initVersion();
  initPowerButton();
  onSnapshot(clearOverSilence);
  initIpDisplay();
  initGraph();
  initStats();
  initDiagnostics();
  initCapabilities();
}

// Public re-exports for main.ts and other consumers.
export { startPublicIpAutoRefresh, updatePublicIp };
