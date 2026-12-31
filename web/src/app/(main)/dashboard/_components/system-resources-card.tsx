"use client";

import type * as React from "react";

import {
  ArrowDownIcon,
  ArrowLeftRightIcon,
  ArrowUpIcon,
  BoxIcon,
  CpuIcon,
  GaugeIcon,
  HardDriveIcon,
  MemoryStickIcon,
  NetworkIcon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  ServerIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { intlLocale, t } from "@/i18n";
import { formatBytes } from "@/lib/format";
import type { SystemResourceDisk, SystemResourceDiskIO, SystemResourceNetwork, SystemResources } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  formatLoad,
  formatPercent,
  formatRate,
  formatUptime,
  maxDiskPercent,
  RESOURCE_STALE_SECONDS,
  type ResourceLevel,
  resourceLevel,
  worstResourceLevel,
} from "../_state/system-resources";
import { useSystemResources } from "./use-system-resources";

/** The header indicator scrolls to this element. */
const CARD_ID = "system-resources";

const LEVEL_LABELS: Record<ResourceLevel, string> = {
  normal: t("Normal"),
  warning: t("Warning"),
  critical: t("Critical"),
};

// Same palette as the status colours on the rest of the dashboard.
const LEVEL_TEXT: Record<ResourceLevel, string> = {
  normal: "text-emerald-500",
  warning: "text-amber-400",
  critical: "text-red-400",
};

const LEVEL_BAR: Record<ResourceLevel, string> = {
  normal: "bg-emerald-500",
  warning: "bg-amber-400",
  critical: "bg-red-400",
};

const LEVEL_BADGE: Record<ResourceLevel, string> = {
  normal: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-400",
  critical: "border-red-500/30 bg-red-500/10 text-red-400",
};

const DISK_LABELS: Record<SystemResourceDisk["id"], string> = {
  data: t("Disk · data directory"),
  root: t("Disk · root filesystem"),
};

function Meter({
  icon: Icon,
  label,
  percent,
  title,
  children,
}: {
  icon: React.ElementType;
  label: string;
  percent: number | null | undefined;
  title?: string;
  children: React.ReactNode;
}) {
  const level = resourceLevel(percent);
  return (
    <div className="min-w-0 rounded-lg border bg-muted/20 px-3 py-2" title={title}>
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5 text-[10px] text-muted-foreground">
          <Icon className="size-3 shrink-0" />
          <span className="truncate">{label}</span>
        </div>
        <span className={cn("font-semibold text-sm tabular-nums", level && LEVEL_TEXT[level])}>
          {formatPercent(percent)}
          {level && level !== "normal" && <span className="sr-only"> {LEVEL_LABELS[level]}</span>}
        </span>
      </div>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent ?? undefined}
        className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted"
      >
        <div
          className={cn("h-full rounded-full transition-[width] duration-500", level ? LEVEL_BAR[level] : "bg-muted")}
          style={{ width: `${Math.min(100, Math.max(0, percent ?? 0))}%` }}
        />
      </div>
      <div className="mt-1.5 text-[10px] text-muted-foreground leading-snug">{children}</div>
    </div>
  );
}

/** A tile with two rates side by side: network down and up, disk read and write. */
function RateTile({
  icon: Icon,
  label,
  title,
  rates,
  children,
}: {
  icon: React.ElementType;
  label: string;
  title: string;
  rates: { icon?: React.ElementType; caption: string; value: number | null }[];
  children: React.ReactNode;
}) {
  return (
    <div className="min-w-0 rounded-lg border bg-muted/20 px-3 py-2" title={title}>
      <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
        <Icon className="size-3 shrink-0" />
        <span className="truncate">{label}</span>
      </div>
      <dl className="mt-1 grid grid-cols-2 gap-2">
        {rates.map(({ icon: RateIcon, caption, value }) => (
          <div key={caption} className="min-w-0">
            <dd className="flex items-center gap-0.5 font-semibold text-sm tabular-nums">
              {RateIcon && <RateIcon className="size-3 shrink-0 text-muted-foreground" />}
              <span className="truncate">{formatRate(value)}</span>
            </dd>
            <dt className="truncate text-[9px] text-muted-foreground">{caption}</dt>
          </div>
        ))}
      </dl>
      <div className="mt-1 text-[10px] text-muted-foreground leading-snug">{children}</div>
    </div>
  );
}

function NetworkTile({ network }: { network: SystemResourceNetwork }) {
  const inContainer = network.scope === "container";
  // One or two interfaces are named; "1 interfaces" would be the usual case otherwise.
  const active = network.interfaces.filter((i) => i.up).map((i) => i.name);
  const summary =
    active.length > 0 && active.length <= 2 && active.length === network.active_count
      ? active.join(", ")
      : t("{count} interfaces", { count: network.active_count || network.interface_count });
  const title = [
    inContainer
      ? t("Traffic of this container's own network interfaces, not of the whole host.")
      : t(
          "Traffic on the machine's network cards. Bridges, container and tunnel interfaces are left out so nothing is counted twice.",
        ),
    ...network.interfaces.map(
      (i) => `${i.name}: ↓ ${formatRate(i.rx_bytes_per_sec)} ↑ ${formatRate(i.tx_bytes_per_sec)}`,
    ),
  ].join("\n");
  const tcp = network.tcp;
  return (
    <RateTile
      icon={NetworkIcon}
      label={inContainer ? t("Network · container") : t("Network")}
      title={title}
      rates={[
        { icon: ArrowDownIcon, caption: t("Download speed"), value: network.rx_bytes_per_sec },
        { icon: ArrowUpIcon, caption: t("Upload speed"), value: network.tx_bytes_per_sec },
      ]}
    >
      <div>
        {t("Total ↓ {down} · ↑ {up}", { down: formatBytes(network.rx_bytes), up: formatBytes(network.tx_bytes) })}
        {" · "}
        {summary}
      </div>
      {tcp && (
        <div>
          {tcp.active_opens_per_sec != null && tcp.passive_opens_per_sec != null
            ? t("TCP: {established} established · {outbound}/s out · {inbound}/s in", {
                established: tcp.established,
                outbound: tcp.active_opens_per_sec,
                inbound: tcp.passive_opens_per_sec,
              })
            : t("TCP: {established} established", { established: tcp.established })}
        </div>
      )}
    </RateTile>
  );
}

function DiskIOTile({ io }: { io: SystemResourceDiskIO }) {
  const devices =
    io.devices.length > 0 && io.devices.length <= 2 && io.devices.length === io.device_count
      ? io.devices.join(", ")
      : t("{count} devices", { count: io.device_count });
  return (
    <RateTile
      icon={ArrowLeftRightIcon}
      label={t("Disk I/O")}
      title={t("Whole disks of the machine. Partitions and stacked volumes are left out so nothing is counted twice.")}
      rates={[
        { caption: t("Read speed"), value: io.read_bytes_per_sec },
        { caption: t("Write speed"), value: io.write_bytes_per_sec },
      ]}
    >
      <div>
        {t("Total read {read} · written {written}", {
          read: formatBytes(io.read_bytes),
          written: formatBytes(io.write_bytes),
        })}
        {" · "}
        {devices}
      </div>
    </RateTile>
  );
}

function LoadTile({ resources }: { resources: SystemResources }) {
  const { load, cpu, host_uptime_seconds: hostUptime } = resources;
  if (!load) return null;
  return (
    <div className="min-w-0 rounded-lg border bg-muted/20 px-3 py-2">
      <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
        <GaugeIcon className="size-3 shrink-0" />
        <span className="truncate">{t("Load average")}</span>
      </div>
      <dl className="mt-1 grid grid-cols-3 gap-2">
        {(
          [
            ["1m", load.load1],
            ["5m", load.load5],
            ["15m", load.load15],
          ] as const
        ).map(([window, value]) => (
          <div key={window}>
            <dd className="font-semibold text-sm tabular-nums">{formatLoad(value)}</dd>
            <dt className="text-[9px] text-muted-foreground">{window}</dt>
          </div>
        ))}
      </dl>
      <div className="mt-1 truncate text-[10px] text-muted-foreground">
        {[
          cpu ? t("{count} cores", { count: cpu.cores }) : "",
          hostUptime == null ? "" : t("Host uptime {duration}", { duration: formatUptime(hostUptime) }),
        ]
          .filter(Boolean)
          .join(" · ")}
      </div>
    </div>
  );
}

function ContainerRow({ container }: { container: NonNullable<SystemResources["container"]> }) {
  const memoryLevel = resourceLevel(container.memory_percent);
  const parts: React.ReactNode[] = [];
  if (container.memory_used_bytes != null) {
    parts.push(
      <span key="memory" className={cn(memoryLevel && memoryLevel !== "normal" && LEVEL_TEXT[memoryLevel])}>
        {container.memory_limit_bytes != null
          ? t("Memory {used} of {limit} ({percent})", {
              used: formatBytes(container.memory_used_bytes),
              limit: formatBytes(container.memory_limit_bytes),
              percent: formatPercent(container.memory_percent),
            })
          : t("Memory {used} · no limit", { used: formatBytes(container.memory_used_bytes) })}
      </span>,
    );
  }
  if (container.cpu_limit_cores != null) {
    parts.push(<span key="cpu-limit">{t("CPU limit {cores} cores", { cores: container.cpu_limit_cores })}</span>);
  }
  if (container.cpu_percent != null) {
    parts.push(<span key="cpu">{t("CPU {percent}", { percent: formatPercent(container.cpu_percent) })}</span>);
  }
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
      <span className="flex items-center gap-1 font-medium text-foreground">
        <BoxIcon className="size-3 text-muted-foreground" />
        {container.runtime ? t("Container") : t("Control group")}
      </span>
      <span className="font-mono">
        {[container.runtime, `cgroup v${container.cgroup_version}`].filter(Boolean).join(" · ")}
      </span>
      {parts}
    </div>
  );
}

function ProcessRow({ resources }: { resources: SystemResources }) {
  const { process: proc, platform } = resources;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
      <span className="flex items-center gap-1 font-medium text-foreground">
        <ServerIcon className="size-3 text-muted-foreground" />
        {t("ARTEX process")}
      </span>
      <span className="font-mono">PID {proc.pid}</span>
      <span>{t("Uptime {duration}", { duration: formatUptime(proc.uptime_seconds) })}</span>
      <span>{t("{count} goroutines", { count: proc.goroutines })}</span>
      <span>{t("Heap {size}", { size: formatBytes(proc.heap_alloc_bytes) })}</span>
      {proc.rss_bytes != null && <span>{t("RSS {size}", { size: formatBytes(proc.rss_bytes) })}</span>}
      {proc.cpu_percent != null && <span>{t("CPU {percent}", { percent: formatPercent(proc.cpu_percent) })}</span>}
      <span className="font-mono">
        {proc.go_version} · {platform.os}/{platform.arch}
      </span>
    </div>
  );
}

function Meters({ resources }: { resources: SystemResources }) {
  const { cpu, memory, disks } = resources;
  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-2">
      {cpu && (
        <Meter icon={CpuIcon} label={t("CPU")} percent={cpu.percent}>
          {cpu.percent === null ? t("Measuring…") : t("{count} cores", { count: cpu.cores })}
        </Meter>
      )}
      {memory && (
        <Meter icon={MemoryStickIcon} label={t("Memory")} percent={memory.percent}>
          {t("{used} of {total}", { used: formatBytes(memory.used_bytes), total: formatBytes(memory.total_bytes) })}
          {memory.swap_total_bytes > 0 &&
            ` · ${t("Swap {used} of {total}", {
              used: formatBytes(memory.swap_used_bytes),
              total: formatBytes(memory.swap_total_bytes),
            })}`}
        </Meter>
      )}
      {disks.map((disk) => (
        <Meter
          key={disk.id}
          icon={HardDriveIcon}
          label={DISK_LABELS[disk.id] ?? t("Disk")}
          percent={disk.percent}
          title={disk.path}
        >
          {t("{used} of {total}", { used: formatBytes(disk.used_bytes), total: formatBytes(disk.total_bytes) })}
          {" · "}
          {t("{free} free", { free: formatBytes(disk.free_bytes) })}
        </Meter>
      ))}
      {resources.disk_io && <DiskIOTile io={resources.disk_io} />}
      {resources.network && <NetworkTile network={resources.network} />}
      <LoadTile resources={resources} />
    </div>
  );
}

/**
 * Dashboard card: host CPU, memory, disk and load, network and disk throughput,
 * the limits of the container the server runs in, and the server process.
 * Streams every 5 s; `paused` is owned by the page so the header indicator stops
 * with it.
 */
export function SystemResourcesCard({
  paused,
  onPausedChange,
}: {
  paused: boolean;
  onPausedChange: (paused: boolean) => void;
}) {
  const { data: resources, disconnected, fetching, refresh } = useSystemResources({ paused });
  // While paused nothing reconnects; only a manual refresh tries again.
  const unavailable = t("System resources are unavailable: {error}", {
    error: paused ? t("Connection lost") : t("Reconnecting…"),
  });
  const level = worstResourceLevel(resources);
  const stale = resources !== undefined && resources.age_seconds > RESOURCE_STALE_SECONDS;

  let status = "";
  // A lost connection keeps the earlier values on screen, so say that they are not current.
  if (resources && disconnected) status = unavailable;
  else if (resources && stale) status = t("Data is {seconds}s old", { seconds: Math.round(resources.age_seconds) });
  else if (resources)
    status = t("Updated {time}", { time: new Date(resources.sampled_at).toLocaleTimeString(intlLocale) });

  let body: React.ReactNode;
  if (resources) {
    body = (
      <>
        {resources.platform.supported ? (
          <Meters resources={resources} />
        ) : (
          <p className="rounded-lg border bg-muted/10 px-3 py-3 text-[10px] text-muted-foreground leading-relaxed">
            {t(
              "Host CPU, memory, disk and load are only available when the server runs on Linux. Process statistics are shown below.",
            )}
          </p>
        )}
        <div className="mt-3 flex flex-col gap-1.5 border-t pt-3 text-[10px] text-muted-foreground">
          {resources.container && <ContainerRow container={resources.container} />}
          <ProcessRow resources={resources} />
        </div>
      </>
    );
  } else if (disconnected) {
    body = (
      <div
        role="alert"
        className="flex flex-wrap items-center justify-between gap-2 py-4 text-muted-foreground text-xs"
      >
        <span>{unavailable}</span>
        <Button variant="outline" size="xs" onClick={refresh} disabled={fetching}>
          {t("Retry")}
        </Button>
      </div>
    );
  } else {
    body = (
      <div aria-busy="true" className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-2">
        {["cpu", "memory", "disk", "disk-io", "network", "load"].map((slot) => (
          <div key={slot} className="h-[72px] animate-pulse rounded-lg border bg-muted/20" />
        ))}
      </div>
    );
  }

  return (
    <Card id={CARD_ID} className="scroll-mt-16 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-xs">
          <CpuIcon className="size-3.5 text-muted-foreground" />
          {t("System resources")}
          {level && (
            <Badge variant="outline" className={cn("text-[10px]", LEVEL_BADGE[level])}>
              {LEVEL_LABELS[level]}
            </Badge>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          <span
            className={cn(
              "text-[10px] text-muted-foreground tabular-nums",
              (stale || disconnected) && "text-amber-400",
            )}
          >
            {status}
          </span>
          <Button
            variant={paused ? "secondary" : "outline"}
            size="xs"
            onClick={() => onPausedChange(!paused)}
            aria-label={paused ? t("Resume auto-refresh") : t("Pause auto-refresh")}
            aria-pressed={paused}
          >
            {paused ? <PlayIcon /> : <PauseIcon />}
            {paused ? t("Paused") : t("Auto-refresh")}
          </Button>
          <Button
            variant="ghost"
            size="icon-xs"
            onClick={refresh}
            disabled={fetching}
            aria-label={t("Refresh")}
            title={t("Refresh")}
          >
            <RefreshCwIcon />
          </Button>
        </div>
      </div>

      {body}
    </Card>
  );
}

/**
 * Compact summary for the dashboard header: CPU, memory, the fullest disk and the
 * network speed, tinted by the worst level. Renders nothing until there is something to
 * summarise (first load, a lost connection, a server that is not on Linux).
 */
export function SystemResourcesIndicator({ paused }: { paused: boolean }) {
  const { data: resources, disconnected } = useSystemResources({ paused });
  if (disconnected || !resources?.platform.supported) return null;
  const level = worstResourceLevel(resources);
  if (!level) return null;
  const cpu = formatPercent(resources.cpu?.percent, 0);
  const memory = formatPercent(resources.memory?.percent, 0);
  const disk = formatPercent(maxDiskPercent(resources), 0);
  const down = resources.network?.rx_bytes_per_sec;
  const up = resources.network?.tx_bytes_per_sec;
  const hasNetwork = down != null && up != null;
  return (
    <button
      type="button"
      onClick={() => document.getElementById(CARD_ID)?.scrollIntoView({ behavior: "smooth", block: "start" })}
      aria-label={
        hasNetwork
          ? t("System resources: CPU {cpu}, memory {memory}, disk {disk}, network down {down}, up {up}", {
              cpu,
              memory,
              disk,
              down: formatRate(down),
              up: formatRate(up),
            })
          : t("System resources: CPU {cpu}, memory {memory}, disk {disk}", { cpu, memory, disk })
      }
      className={cn(
        "inline-flex items-center gap-2.5 rounded-full border px-2.5 py-1 text-[10px] tabular-nums transition-colors hover:bg-muted/40",
        level === "normal" ? "text-muted-foreground" : LEVEL_BADGE[level],
      )}
    >
      <span className={cn("size-1.5 shrink-0 rounded-full", LEVEL_BAR[level])} />
      <span className="inline-flex items-center gap-1">
        <CpuIcon className="size-3" />
        {cpu}
      </span>
      <span className="inline-flex items-center gap-1">
        <MemoryStickIcon className="size-3" />
        {memory}
      </span>
      <span className="inline-flex items-center gap-1">
        <HardDriveIcon className="size-3" />
        {disk}
      </span>
      {hasNetwork && (
        <span className="hidden items-center gap-1 sm:inline-flex">
          <ArrowDownIcon className="size-3" />
          {formatRate(down)}
          <ArrowUpIcon className="size-3" />
          {formatRate(up)}
        </span>
      )}
    </button>
  );
}
