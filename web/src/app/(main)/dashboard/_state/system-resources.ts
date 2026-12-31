import type { SystemResources } from "@/lib/types";

export type ResourceLevel = "normal" | "warning" | "critical";

/** At or above these percentages a meter turns amber, then red. */
export const RESOURCE_WARNING_PERCENT = 75;
export const RESOURCE_CRITICAL_PERCENT = 90;

/** The server samples every 5 s; polling faster only returns the same snapshot. */
export const RESOURCE_POLL_MS = 5000;
/** The first answer after a server start has no CPU percentage yet; the next sample is 1 s later. */
export const RESOURCE_PRIME_POLL_MS = 1500;
/** After a failed read (an older server, a restart) retry slowly instead of every 5 s. */
export const RESOURCE_ERROR_POLL_MS = 30_000;
/** A snapshot older than three sampling intervals means the server-side sampler is stuck. */
export const RESOURCE_STALE_SECONDS = 15;

/** Threshold level of a percentage; null when there is no value to judge. */
export function resourceLevel(percent: number | null | undefined): ResourceLevel | null {
  if (percent == null || !Number.isFinite(percent)) return null;
  if (percent >= RESOURCE_CRITICAL_PERCENT) return "critical";
  if (percent >= RESOURCE_WARNING_PERCENT) return "warning";
  return "normal";
}

const RANK: Record<ResourceLevel, number> = { normal: 0, warning: 1, critical: 2 };

/** The fullest disk, or null when no disk is reported. */
export function maxDiskPercent(resources: Pick<SystemResources, "disks">): number | null {
  let max: number | null = null;
  for (const disk of resources.disks ?? []) {
    if (Number.isFinite(disk.percent) && (max === null || disk.percent > max)) max = disk.percent;
  }
  return max;
}

/**
 * Worst level across host CPU, host memory, the container memory limit and every disk.
 * Load average and process figures have no threshold. Null when nothing is measurable.
 */
export function worstResourceLevel(resources: SystemResources | undefined): ResourceLevel | null {
  if (!resources) return null;
  let worst: ResourceLevel | null = null;
  for (const percent of [
    resources.cpu?.percent,
    resources.memory?.percent,
    resources.container?.memory_percent,
    maxDiskPercent(resources),
  ]) {
    const level = resourceLevel(percent);
    if (level && (worst === null || RANK[level] > RANK[worst])) worst = level;
  }
  return worst;
}

/** Delay until the next automatic refresh, or false to stop refreshing. */
export function resourcePollDelay(
  resources: SystemResources | undefined,
  { paused, failed }: { paused: boolean; failed: boolean },
): number | false {
  if (paused) return false;
  if (failed) return RESOURCE_ERROR_POLL_MS;
  if (resources?.cpu && resources.cpu.percent === null) return RESOURCE_PRIME_POLL_MS;
  return RESOURCE_POLL_MS;
}

/** "12.3%", or "—" when the value is missing. */
export function formatPercent(percent: number | null | undefined, digits = 1): string {
  if (percent == null || !Number.isFinite(percent)) return "—";
  return `${percent.toFixed(digits)}%`;
}

/** Uptime from seconds: 42s, 3m05s, 2h07m, 5d 3h. */
export function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  const s = Math.floor(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h${String(m % 60).padStart(2, "0")}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

/** Load averages always show two decimals, as /proc/loadavg and uptime(1) do. */
export function formatLoad(value: number): string {
  return Number.isFinite(value) ? value.toFixed(2) : "—";
}
