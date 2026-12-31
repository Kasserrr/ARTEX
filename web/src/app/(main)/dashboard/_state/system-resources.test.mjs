import {
  formatLoad,
  formatPercent,
  formatRate,
  formatUptime,
  maxDiskPercent,
  resourceLevel,
  worstResourceLevel,
} from "./system-resources.ts";
import assert from "node:assert/strict";
import test from "node:test";

function resources(overrides = {}) {
  return {
    sampled_at: "2026-12-31T08:00:00Z",
    age_seconds: 0,
    interval_seconds: 5,
    platform: { os: "linux", arch: "amd64", supported: true },
    cpu: { percent: 12.5, cores: 8 },
    load: { load1: 0.5, load5: 0.4, load15: 0.3 },
    memory: {
      total_bytes: 16,
      used_bytes: 4,
      available_bytes: 12,
      percent: 25,
      swap_total_bytes: 0,
      swap_used_bytes: 0,
    },
    disks: [{ id: "data", path: "/app/data", total_bytes: 100, used_bytes: 40, free_bytes: 60, percent: 40 }],
    container: null,
    process: {
      pid: 1,
      uptime_seconds: 10,
      goroutines: 20,
      gomaxprocs: 8,
      heap_alloc_bytes: 1,
      go_sys_bytes: 2,
      rss_bytes: 3,
      cpu_percent: 1,
      go_version: "go1.26.12",
    },
    host_uptime_seconds: 100,
    ...overrides,
  };
}

test("levels change exactly at 75% and 90%", () => {
  assert.equal(resourceLevel(0), "normal");
  assert.equal(resourceLevel(74.9), "normal");
  assert.equal(resourceLevel(75), "warning");
  assert.equal(resourceLevel(89.9), "warning");
  assert.equal(resourceLevel(90), "critical");
  assert.equal(resourceLevel(100), "critical");
});

test("a missing or invalid percentage has no level", () => {
  for (const value of [null, undefined, Number.NaN, Number.POSITIVE_INFINITY]) assert.equal(resourceLevel(value), null);
});

test("the worst level covers CPU, memory, the container limit and every disk", () => {
  assert.equal(worstResourceLevel(undefined), null);
  assert.equal(worstResourceLevel(resources()), "normal");
  assert.equal(worstResourceLevel(resources({ cpu: { percent: 80, cores: 8 } })), "warning");
  assert.equal(
    worstResourceLevel(
      resources({
        disks: [
          { id: "data", path: "/d", total_bytes: 1, used_bytes: 1, free_bytes: 0, percent: 10 },
          { id: "root", path: "/", total_bytes: 1, used_bytes: 1, free_bytes: 0, percent: 95 },
        ],
      }),
    ),
    "critical",
  );
  const container = {
    runtime: "docker",
    cgroup_version: 2,
    memory_limit_bytes: 4,
    memory_used_bytes: 3.7,
    memory_percent: 92.5,
    cpu_limit_cores: null,
    cpu_percent: null,
  };
  assert.equal(worstResourceLevel(resources({ container })), "critical");
  // A warning elsewhere does not hide a critical value, and the order of the inputs does not matter.
  assert.equal(worstResourceLevel(resources({ container, cpu: { percent: 80, cores: 8 } })), "critical");
});

test("an unsupported platform or a first sample without CPU has no level to show", () => {
  assert.equal(worstResourceLevel(resources({ cpu: null, memory: null, disks: [], load: null })), null);
  assert.equal(worstResourceLevel(resources({ cpu: { percent: null, cores: 8 }, memory: null, disks: [] })), null);
  // The process and the container CPU share never raise the level.
  assert.equal(worstResourceLevel(resources({ process: { ...resources().process, cpu_percent: 380 } })), "normal");
});

test("the fullest disk is reported, and no disks means no value", () => {
  assert.equal(maxDiskPercent(resources({ disks: [] })), null);
  assert.equal(maxDiskPercent({ disks: undefined }), null);
  assert.equal(
    maxDiskPercent(
      resources({
        disks: [
          { id: "data", path: "/d", total_bytes: 1, used_bytes: 1, free_bytes: 0, percent: 61.5 },
          { id: "root", path: "/", total_bytes: 1, used_bytes: 1, free_bytes: 0, percent: 12 },
        ],
      }),
    ),
    61.5,
  );
});

test("percentages keep one decimal and missing values render as a dash", () => {
  assert.equal(formatPercent(12.34), "12.3%");
  assert.equal(formatPercent(0), "0.0%");
  assert.equal(formatPercent(100), "100.0%");
  assert.equal(formatPercent(42.6, 0), "43%");
  for (const value of [null, undefined, Number.NaN]) assert.equal(formatPercent(value), "—");
});

test("rates are bytes per second, and a missing rate renders as a dash", () => {
  assert.equal(formatRate(0), "0 B/s");
  assert.equal(formatRate(1536), "1.5 KB/s");
  assert.equal(formatRate(1_048_576), "1.0 MB/s");
  for (const value of [null, undefined, Number.NaN]) assert.equal(formatRate(value), "—");
});

test("throughput never raises the level", () => {
  const gigabyte = 1024 ** 3;
  const busy = {
    network: {
      scope: "host",
      rx_bytes_per_sec: gigabyte,
      tx_bytes_per_sec: gigabyte,
      rx_bytes: 1,
      tx_bytes: 1,
      interface_count: 0,
      active_count: 0,
      interfaces: [],
      tcp: null,
    },
    disk_io: {
      read_bytes_per_sec: gigabyte,
      write_bytes_per_sec: gigabyte,
      read_bytes: 1,
      write_bytes: 1,
      device_count: 0,
      devices: [],
    },
  };
  assert.equal(worstResourceLevel(resources(busy)), "normal");
  // Null sections (not on Linux) and absent ones (an older server) are the same to the level.
  assert.equal(worstResourceLevel(resources({ network: null, disk_io: null })), "normal");
});

test("uptime switches units at a minute, an hour and a day", () => {
  assert.equal(formatUptime(0), "0s");
  assert.equal(formatUptime(59.9), "59s");
  assert.equal(formatUptime(185), "3m05s");
  assert.equal(formatUptime(2 * 3600 + 7 * 60), "2h07m");
  assert.equal(formatUptime(86_399), "23h59m");
  assert.equal(formatUptime(86_400), "1d 0h");
  assert.equal(formatUptime(5 * 86_400 + 3 * 3600 + 59), "5d 3h");
  for (const value of [null, undefined, -1, Number.NaN]) assert.equal(formatUptime(value), "—");
});

test("load averages always show two decimals", () => {
  assert.equal(formatLoad(0.5), "0.50");
  assert.equal(formatLoad(12), "12.00");
  assert.equal(formatLoad(Number.NaN), "—");
});
