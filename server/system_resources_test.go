package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

const procStatFixture = `cpu  4705 150 1120 16250856 520 30 45 10 200 0
cpu0 2352 75 560 8125428 260 15 22 5 100 0
intr 1234567 0 0
ctxt 98765
btime 1767139200
`

func TestParseProcStat(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		in   string
		want cpuTimes
		ok   bool
	}{
		// 4705+150+1120+16250856+520+30+45+10; guest (200) is already inside user.
		{"modern kernel", procStatFixture, cpuTimes{total: 16257436, idle: 16251376}, true},
		{"kernel 2.6 without steal", "cpu  10 20 30 40 50 60 70\n", cpuTimes{total: 280, idle: 90}, true},
		{"only four columns", "cpu 1 2 3 4\n", cpuTimes{total: 10, idle: 4}, true},
		{"per-cpu lines only", "cpu0 1 2 3 4 5\n", cpuTimes{}, false},
		{"not a number", "cpu a b c d e\n", cpuTimes{}, false},
		{"negative", "cpu 1 -2 3 4 5\n", cpuTimes{}, false},
		{"empty", "", cpuTimes{}, false},
	} {
		got, ok := parseProcStat([]byte(tc.in))
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %+v ok=%v, want %+v ok=%v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCPUPercent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		prev, cur cpuTimes
		want      float64
		ok        bool
	}{
		{"quarter busy", cpuTimes{1000, 800}, cpuTimes{2000, 1550}, 25, true},
		{"idle", cpuTimes{1000, 800}, cpuTimes{2000, 1800}, 0, true},
		{"saturated", cpuTimes{1000, 800}, cpuTimes{2000, 800}, 100, true},
		{"no time passed", cpuTimes{1000, 800}, cpuTimes{1000, 800}, 0, false},
		{"counter reset", cpuTimes{1000, 800}, cpuTimes{10, 5}, 0, false},
		{"idle went backwards", cpuTimes{1000, 800}, cpuTimes{2000, 700}, 0, false},
		// iowait can jitter so that idle advances more than total: clamp, never negative.
		{"idle ahead of total", cpuTimes{1000, 800}, cpuTimes{1100, 950}, 0, true},
	} {
		got, ok := cpuPercent(tc.prev, tc.cur)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %v ok=%v, want %v ok=%v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

const meminfoFixture = `MemTotal:       16303428 kB
MemFree:         1203428 kB
MemAvailable:    9303428 kB
Buffers:          403428 kB
Cached:          6003428 kB
SwapCached:            0 kB
SwapTotal:       2097148 kB
SwapFree:        1048574 kB
HugePages_Total:       0
`

func TestParseMeminfo(t *testing.T) {
	t.Parallel()
	m, ok := parseMeminfo([]byte(meminfoFixture))
	want := memInfo{total: 16303428 << 10, available: 9303428 << 10, swapTotal: 2097148 << 10, swapFree: 1048574 << 10}
	if !ok || m != want {
		t.Fatalf("got %+v ok=%v, want %+v", m, ok, want)
	}
	// Kernels before 3.14 have no MemAvailable: free + buffers + page cache.
	old, ok := parseMeminfo([]byte("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 250 kB\n"))
	if !ok || old.available != 400<<10 || old.swapTotal != 0 {
		t.Fatalf("old kernel: %+v ok=%v", old, ok)
	}
	// Available can never exceed total (a corrupt or racing read).
	capped, _ := parseMeminfo([]byte("MemTotal: 1000 kB\nMemAvailable: 5000 kB\n"))
	if capped.available != capped.total {
		t.Fatalf("available %d not capped at total %d", capped.available, capped.total)
	}
	for _, bad := range []string{"", "MemFree: 5 kB\n", "MemTotal: 0 kB\n", "MemTotal: x kB\n", "garbage"} {
		if _, ok := parseMeminfo([]byte(bad)); ok {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestParseLoadavgAndUptime(t *testing.T) {
	t.Parallel()
	l, ok := parseLoadavg([]byte("0.52 1.25 12.00 3/1234 56789\n"))
	if !ok || l != (resourceLoad{Load1: 0.52, Load5: 1.25, Load15: 12}) {
		t.Fatalf("loadavg: %+v ok=%v", l, ok)
	}
	for _, bad := range []string{"", "0.5 0.4", "a b c", "-1 0 0", "NaN 0 0", "Inf 0 0"} {
		if _, ok := parseLoadavg([]byte(bad)); ok {
			t.Errorf("loadavg %q: accepted", bad)
		}
	}
	if u, ok := parseUptime([]byte("351735.47 2812345.12\n")); !ok || u != 351735 {
		t.Fatalf("uptime: %d ok=%v", u, ok)
	}
	for _, bad := range []string{"", "x", "-5 1", "NaN"} {
		if _, ok := parseUptime([]byte(bad)); ok {
			t.Errorf("uptime %q: accepted", bad)
		}
	}
}

func TestParseCgroupLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in      string
		limit   uint64
		limited bool
		ok      bool
	}{
		{"max\n", 0, false, true},                 // v2 unlimited
		{"4294967296\n", 4 << 30, true, true},     // 4 GiB
		{"9223372036854771712\n", 0, false, true}, // v1 unlimited (PAGE_COUNTER_MAX)
		{"-1\n", 0, false, true},
		{"0\n", 0, false, true},
		{"", 0, false, false},
		{"lots", 0, false, false},
	} {
		limit, limited, ok := parseCgroupLimit([]byte(tc.in))
		if limit != tc.limit || limited != tc.limited || ok != tc.ok {
			t.Errorf("%q: got (%d,%v,%v), want (%d,%v,%v)", tc.in, limit, limited, ok, tc.limit, tc.limited, tc.ok)
		}
	}
}

func TestParseCPUMax(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in      string
		cores   float64
		limited bool
		ok      bool
	}{
		{"max 100000\n", 0, false, true},
		{"200000 100000\n", 2, true, true},
		{"50000 100000\n", 0.5, true, true},
		{"150000 100000\n", 1.5, true, true},
		{"100000 0\n", 0, false, false},
		{"100000\n", 0, false, false},
		{"", 0, false, false},
		{"a b\n", 0, false, false},
	} {
		cores, limited, ok := parseCPUMax([]byte(tc.in))
		if cores != tc.cores || limited != tc.limited || ok != tc.ok {
			t.Errorf("%q: got (%v,%v,%v), want (%v,%v,%v)", tc.in, cores, limited, ok, tc.cores, tc.limited, tc.ok)
		}
	}
	// cgroup v1: quota -1 is unlimited.
	if _, limited, ok := cpuQuotaCores("-1\n", "100000\n"); limited || !ok {
		t.Errorf("v1 quota -1: limited=%v ok=%v", limited, ok)
	}
	if cores, limited, ok := cpuQuotaCores("250000\n", "100000\n"); cores != 2.5 || !limited || !ok {
		t.Errorf("v1 quota: %v %v %v", cores, limited, ok)
	}
}

func TestParseProcSelfCgroup(t *testing.T) {
	t.Parallel()
	v2, has, v1 := parseProcSelfCgroup([]byte("0::/system.slice/artex.service\n"))
	if !has || v2 != "/system.slice/artex.service" || len(v1) != 0 {
		t.Fatalf("v2: %q %v %v", v2, has, v1)
	}
	_, has, v1 = parseProcSelfCgroup([]byte("12:memory:/docker/abc\n5:cpu,cpuacct:/docker/abc\n1:name=systemd:/docker/abc\n"))
	if has || v1["memory"] != "/docker/abc" || v1["cpu"] != "/docker/abc" || v1["cpuacct"] != "/docker/abc" {
		t.Fatalf("v1: has=%v %v", has, v1)
	}
	// Hybrid hosts list both; a path may itself contain colons.
	v2, has, v1 = parseProcSelfCgroup([]byte("4:memory:/a:b\n0::/user.slice\n\nbroken\n"))
	if !has || v2 != "/user.slice" || v1["memory"] != "/a:b" {
		t.Fatalf("hybrid: %q %v %v", v2, has, v1)
	}
}

// writeTree writes files (path -> content) under a new temporary root.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReadCgroupV2(t *testing.T) {
	t.Parallel()
	// A Docker container with its own cgroup namespace: the path is "/".
	root := writeTree(t, map[string]string{
		"proc/self/cgroup":                 "0::/\n",
		"sys/fs/cgroup/cgroup.controllers": "cpu memory pids\n",
		"sys/fs/cgroup/memory.max":         "4294967296\n",
		"sys/fs/cgroup/memory.current":     "1610612736\n",
		"sys/fs/cgroup/memory.stat":        "anon 900000000\ninactive_file 536870912\nactive_file 1\n",
		"sys/fs/cgroup/cpu.max":            "200000 100000\n",
		"sys/fs/cgroup/cpu.stat":           "usage_usec 123456789\nuser_usec 1\n",
		"sys/fs/cgroup/cgroup.events":      "populated 1\nfrozen 0\n",
	})
	c := readCgroup(root)
	if c == nil {
		t.Fatal("no cgroup data")
	}
	want := cgroupSample{version: 2, memLimit: 4 << 30, memLimited: true, memUsed: 1610612736 - 536870912, memOK: true,
		cpuCores: 2, cpuLimited: true, cpuUsageUsec: 123456789, cpuOK: true}
	if *c != want {
		t.Fatalf("got %+v, want %+v", *c, want)
	}

	// A systemd unit: the unit has no limit, its slice has the tighter one.
	root = writeTree(t, map[string]string{
		"proc/self/cgroup":                                         "0::/app.slice/artex.service\n",
		"sys/fs/cgroup/cgroup.controllers":                         "cpu memory\n",
		"sys/fs/cgroup/app.slice/memory.max":                       "2147483648\n",
		"sys/fs/cgroup/app.slice/memory.current":                   "999\n",
		"sys/fs/cgroup/app.slice/cpu.max":                          "50000 100000\n",
		"sys/fs/cgroup/app.slice/artex.service/memory.max":         "max\n",
		"sys/fs/cgroup/app.slice/artex.service/memory.current":     "104857600\n",
		"sys/fs/cgroup/app.slice/artex.service/cpu.max":            "max 100000\n",
		"sys/fs/cgroup/app.slice/artex.service/cpu.stat":           "usage_usec 42\n",
		"sys/fs/cgroup/app.slice/artex.service/cgroup.controllers": "",
		"sys/fs/cgroup/app.slice/artex.service/cgroup.events":      "populated 1\nfrozen 0\n",
	})
	c = readCgroup(root)
	if c == nil || c.memLimit != 2<<30 || !c.memLimited || c.memUsed != 104857600 || c.cpuCores != 0.5 || !c.cpuLimited || c.cpuUsageUsec != 42 {
		t.Fatalf("ancestor limit: %+v", c)
	}

	// The root cgroup of a host has no limits and no memory.current. It does have
	// cpu.stat, for the whole machine: still no container section.
	root = writeTree(t, map[string]string{
		"proc/self/cgroup":                 "0::/\n",
		"sys/fs/cgroup/cgroup.controllers": "cpu memory\n",
		"sys/fs/cgroup/cpu.stat":           "usage_usec 15924426000\n",
	})
	if c := readCgroup(root); c != nil {
		t.Fatalf("root cgroup: %+v", c)
	}
	// No /proc at all.
	if c := readCgroup(t.TempDir()); c != nil {
		t.Fatalf("empty root: %+v", c)
	}
	// A path that tries to leave the mount point stays inside it.
	root = writeTree(t, map[string]string{
		"proc/self/cgroup":                 "0::/../../../etc\n",
		"sys/fs/cgroup/cgroup.controllers": "memory\n",
		"sys/fs/cgroup/memory.max":         "1048576\n",
		"etc/memory.max":                   "1\n",
	})
	if c := readCgroup(root); c == nil || c.memLimit != 1048576 {
		t.Fatalf("path escape: %+v", c)
	}
}

func TestReadCgroupV1(t *testing.T) {
	t.Parallel()
	// Docker on cgroup v1: /proc/self/cgroup names the host path, but only the
	// container's own group is mounted, at the mount point.
	root := writeTree(t, map[string]string{
		"proc/self/cgroup":                           "12:memory:/docker/abc\n5:cpu,cpuacct:/docker/abc\n",
		"sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824\n",
		"sys/fs/cgroup/memory/memory.usage_in_bytes": "629145600\n",
		"sys/fs/cgroup/memory/memory.stat":           "cache 1\ntotal_inactive_file 104857600\n",
		"sys/fs/cgroup/cpu/cpu.cfs_quota_us":         "150000\n",
		"sys/fs/cgroup/cpu/cpu.cfs_period_us":        "100000\n",
		"sys/fs/cgroup/cpuacct/cpuacct.usage":        "5000000000\n",
	})
	c := readCgroup(root)
	want := cgroupSample{version: 1, memLimit: 1 << 30, memLimited: true, memUsed: 629145600 - 104857600, memOK: true,
		cpuCores: 1.5, cpuLimited: true, cpuUsageUsec: 5000000, cpuOK: true}
	if c == nil || *c != want {
		t.Fatalf("got %+v, want %+v", c, want)
	}
	// No limit: usage is still reported, the limit is not.
	root = writeTree(t, map[string]string{
		"proc/self/cgroup":                           "12:memory:/\n5:cpu,cpuacct:/\n",
		"sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n",
		"sys/fs/cgroup/memory/memory.usage_in_bytes": "1000\n",
		"sys/fs/cgroup/cpu/cpu.cfs_quota_us":         "-1\n",
		"sys/fs/cgroup/cpu/cpu.cfs_period_us":        "100000\n",
	})
	c = readCgroup(root)
	if c == nil || c.memLimited || c.cpuLimited || !c.memOK || c.memUsed != 1000 {
		t.Fatalf("unlimited: %+v", c)
	}
}

func TestReadLinuxSample(t *testing.T) {
	t.Parallel()
	root := writeTree(t, map[string]string{
		"proc/stat":                        procStatFixture,
		"proc/meminfo":                     meminfoFixture,
		"proc/loadavg":                     "0.52 1.25 12.00 3/1234 56789\n",
		"proc/uptime":                      "351735.47 2812345.12\n",
		"proc/self/statm":                  "250000 12800 3000 500 0 40000 0\n",
		"proc/self/cgroup":                 "0::/\n",
		"sys/fs/cgroup/cgroup.controllers": "memory\n",
		"sys/fs/cgroup/memory.max":         "max\n",
		"sys/fs/cgroup/memory.current":     "1048576\n",
		".dockerenv":                       "",
	})
	h := readLinuxSample(root, func(string) string { return "" })
	if !h.supported || !h.cpuOK || h.cpu.total != 16257436 || h.mem == nil || h.load == nil || h.uptime == nil || h.cgroup == nil {
		t.Fatalf("sample: %+v", h)
	}
	if h.runtime != "docker" || *h.uptime != 351735 || h.rss == nil || *h.rss != 12800*uint64(os.Getpagesize()) {
		t.Fatalf("runtime=%q uptime=%v rss=%v", h.runtime, h.uptime, h.rss)
	}
	if got := readLinuxSample(root, func(k string) string { return map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1"}[k] }); got.runtime != "kubernetes" {
		t.Fatalf("kubernetes: %q", got.runtime)
	}
	// Every source missing or unreadable (a masked /proc): no panic, empty sections.
	h = readLinuxSample(t.TempDir(), func(string) string { return "" })
	if !h.supported || h.cpuOK || h.mem != nil || h.load != nil || h.uptime != nil || h.cgroup != nil || h.rss != nil || h.runtime != "" {
		t.Fatalf("empty root: %+v", h)
	}
}

// fakeResources is a sampler fed from a script of host samples and a manual clock.
type fakeResources struct {
	mu       sync.Mutex
	now      time.Time
	samples  []hostSample
	collects int
	procCPU  time.Duration
	disks    map[string]diskStat
}

func (f *fakeResources) sampler() *resourceSampler {
	return &resourceSampler{
		dataDir: "/app/data",
		now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
		collect: func() hostSample {
			f.mu.Lock()
			defer f.mu.Unlock()
			h := f.samples[min(f.collects, len(f.samples)-1)]
			f.collects++
			return h
		},
		procCPU: func() (time.Duration, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.procCPU, true
		},
		disk: func(path string) (diskStat, bool) {
			st, ok := f.disks[path]
			return st, ok
		},
	}
}

func (f *fakeResources) advance(d, cpu time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	f.procCPU += cpu
}

func TestResourceSamplerPercentages(t *testing.T) {
	t.Parallel()
	mem := &memInfo{total: 16 << 30, available: 4 << 30, swapTotal: 2 << 30, swapFree: 1 << 30}
	f := &fakeResources{
		now: time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC),
		samples: []hostSample{
			{supported: true, cpu: cpuTimes{1000, 800}, cpuOK: true, mem: mem, runtime: "docker",
				cgroup: &cgroupSample{version: 2, memLimit: 4 << 30, memLimited: true, memUsed: 1 << 30, memOK: true,
					cpuCores: 2, cpuLimited: true, cpuUsageUsec: 1_000_000, cpuOK: true}},
			{supported: true, cpu: cpuTimes{2000, 1550}, cpuOK: true, mem: mem, runtime: "docker",
				cgroup: &cgroupSample{version: 2, memLimit: 4 << 30, memLimited: true, memUsed: 3 << 30, memOK: true,
					cpuCores: 2, cpuLimited: true, cpuUsageUsec: 6_000_000, cpuOK: true}},
		},
		disks: map[string]diskStat{},
	}
	rs := f.sampler()

	first := rs.sample()
	if first.CPU == nil || first.CPU.Percent != nil || first.Container.CPUPercent != nil || first.Process.CPUPercent != nil {
		t.Fatalf("first sample has a percentage without a previous sample: %+v", first)
	}
	if first.Memory.Percent != 75 || first.Memory.UsedBytes != 12<<30 || first.Memory.SwapUsedBytes != 1<<30 {
		t.Fatalf("memory: %+v", first.Memory)
	}
	if first.SampledAt != "2026-12-31T08:00:00Z" || first.IntervalSeconds != 5 {
		t.Fatalf("sampled_at=%q interval=%d", first.SampledAt, first.IntervalSeconds)
	}

	// 5 s later: 25% of the host, 5 CPU-seconds in a 2-core group, 2.5 s of process CPU.
	f.advance(5*time.Second, 2500*time.Millisecond)
	second := rs.sample()
	if second.CPU.Percent == nil || *second.CPU.Percent != 25 {
		t.Fatalf("cpu percent: %v", second.CPU.Percent)
	}
	c := second.Container
	if c.Runtime != "docker" || c.CgroupVersion != 2 || *c.MemoryLimitBytes != 4<<30 || *c.MemoryUsedBytes != 3<<30 || *c.MemoryPercent != 75 {
		t.Fatalf("container memory: %+v", c)
	}
	if *c.CPULimitCores != 2 || c.CPUPercent == nil || *c.CPUPercent != 50 {
		t.Fatalf("container cpu: limit=%v percent=%v", *c.CPULimitCores, c.CPUPercent)
	}
	if second.Process.CPUPercent == nil || *second.Process.CPUPercent != 50 {
		t.Fatalf("process cpu: %v", second.Process.CPUPercent)
	}
	if second.Process.PID != os.Getpid() || second.Process.Goroutines == 0 || second.Process.HeapAllocBytes == 0 ||
		second.Process.GoSysBytes == 0 || second.Process.GoVersion == "" || second.Process.GoMaxProcs < 1 {
		t.Fatalf("process: %+v", second.Process)
	}

	// A second call inside the minimum gap reuses the snapshot instead of
	// computing a percentage over a few milliseconds.
	f.advance(100*time.Millisecond, 0)
	if again := rs.sample(); again != second || f.collects != 2 {
		t.Fatalf("resampled inside the gap: collects=%d", f.collects)
	}
}

func TestResourceSamplerContainerWithoutLimit(t *testing.T) {
	t.Parallel()
	mem := &memInfo{total: 8 << 30, available: 4 << 30}
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), disks: map[string]diskStat{}, samples: []hostSample{
		// A limit above the machine's memory does not bind (Docker Desktop, Kubernetes node allocatable).
		{supported: true, mem: mem, cgroup: &cgroupSample{version: 2, memLimit: 64 << 30, memLimited: true, memUsed: 1 << 30, memOK: true}},
	}}
	snap := f.sampler().sample()
	if snap.Container == nil || snap.Container.MemoryLimitBytes != nil || snap.Container.MemoryPercent != nil ||
		*snap.Container.MemoryUsedBytes != 1<<30 || snap.Container.CPULimitCores != nil {
		t.Fatalf("container: %+v", snap.Container)
	}
	if snap.CPU != nil {
		t.Fatalf("cpu section without /proc/stat: %+v", snap.CPU)
	}
}

func TestResourceSamplerDisks(t *testing.T) {
	t.Parallel()
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), samples: []hostSample{{supported: true}}}
	// df: 100 total, 60 used, 30 available to users (10 reserved for root) -> 60/(60+30).
	f.disks = map[string]diskStat{
		"/app/data": {dev: 7, total: 100 << 30, used: 60 << 30, avail: 30 << 30},
		"/":         {dev: 3, total: 50 << 30, used: 5 << 30, avail: 45 << 30},
	}
	rs := f.sampler()
	rs.rootDir = "/"
	disks := rs.sample().Disks
	if len(disks) != 2 || disks[0].ID != "data" || disks[0].Percent != 66.7 || disks[0].FreeBytes != 30<<30 ||
		disks[1].ID != "root" || disks[1].Percent != 10 {
		t.Fatalf("disks: %+v", disks)
	}

	// The data directory on the root filesystem is reported once, as "data".
	f.disks["/"] = diskStat{dev: 7, total: 100 << 30, used: 60 << 30, avail: 30 << 30}
	f.advance(time.Minute, 0)
	if disks = rs.sample().Disks; len(disks) != 1 || disks[0].ID != "data" {
		t.Fatalf("same filesystem twice: %+v", disks)
	}

	// statfs failing (unsupported OS, path gone): an empty array, not null.
	f.disks = map[string]diskStat{}
	f.advance(time.Minute, 0)
	snap := rs.sample()
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["disks"]) != "[]" {
		t.Fatalf("disks = %s, want []", raw["disks"])
	}
}

// The response always has the same keys; sections that could not be read are null.
func TestSystemResourcesJSONShape(t *testing.T) {
	t.Parallel()
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), samples: []hostSample{{}}, disks: map[string]diskStat{}}
	rs := f.sampler()
	b, err := json.Marshal(rs.current(nil))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range raw {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"age_seconds", "container", "cpu", "disks", "host_uptime_seconds", "interval_seconds", "load", "memory", "platform", "process", "sampled_at"}
	if !slices.Equal(keys, want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	for _, k := range []string{"cpu", "load", "memory", "container", "host_uptime_seconds"} {
		if string(raw[k]) != "null" {
			t.Errorf("%s = %s, want null on an unsupported platform", k, raw[k])
		}
	}
	var out systemResourcesResponse
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Platform.Supported || out.Platform.OS == "" || out.Process.PID != os.Getpid() || out.Process.RSSBytes != nil {
		t.Fatalf("platform=%+v process=%+v", out.Platform, out.Process)
	}
}

// A request never samples once a snapshot exists: it only reads the cached one.
func TestResourceSamplerRequestsDoNotSample(t *testing.T) {
	t.Parallel()
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), samples: []hostSample{{supported: true}}, disks: map[string]diskStat{}}
	rs := f.sampler()
	for range 50 {
		_ = rs.current(nil)
	}
	if f.collects != 1 {
		t.Fatalf("collects = %d, want 1", f.collects)
	}
	f.advance(12*time.Second, 0)
	if got := rs.current(nil).AgeSeconds; got != 12 {
		t.Fatalf("age_seconds = %v, want 12", got)
	}
}

// The background loop and concurrent requests share the snapshot without a race
// (run with -race), and the loop stops with its context.
func TestResourceSamplerConcurrent(t *testing.T) {
	t.Parallel()
	rs := &resourceSampler{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rs.run(ctx); close(done) }()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				if out := rs.current(ctx); out.Process.PID != os.Getpid() || out.Disks == nil {
					t.Errorf("snapshot: %+v", out)
					return
				}
			}
		})
	}
	wg.Wait()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sampler did not stop with its context")
	}
}

// The route is registered as authenticated and served through the production
// chain: 401 without a session or with a bad token, 200 with a session.
func TestSystemResourcesRequiresSession(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	if got := s.apiRoutes().perms["GET /api/system/resources"]; got != perm.Authenticated {
		t.Fatalf("permission = %v, want authenticated", got)
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	other, err := signJWT([]byte("ffffffffffffffffffffffffffffffff"))
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, tc := range []struct {
		name, method, authorization string
		want                        int
	}{
		{"no token", "GET", "", 401},
		{"malformed token", "GET", "Bearer not-a-jwt", 401},
		{"token signed with another key", "GET", "Bearer " + other, 401},
		{"valid session", "GET", "Bearer " + tok, 200},
		{"wrong method", "POST", "Bearer " + tok, 405},
	} {
		r := httptest.NewRequest(tc.method, "/api/system/resources", nil)
		if tc.authorization != "" {
			r.Header.Set("Authorization", tc.authorization)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, w.Code, tc.want)
		}
		if tc.want == 401 && strings.Contains(w.Body.String(), "sampled_at") {
			t.Errorf("%s: a rejected request got resource data: %s", tc.name, w.Body.String())
		}
	}
}

// The authenticated answer is JSON with the documented keys, is not cacheable,
// and carries live process numbers on every OS.
func TestSystemResourcesHTTPResponse(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/system/resources", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type = %q", got)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	for _, k := range []string{"sampled_at", "age_seconds", "interval_seconds", "platform", "cpu", "load", "memory", "disks", "container", "process", "host_uptime_seconds"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %q", k)
		}
	}
	if len(raw) != 11 {
		t.Errorf("%d keys, want 11: %s", len(raw), w.Body.String())
	}
	var out systemResourcesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Platform.OS != runtime.GOOS || out.Platform.Supported != (runtime.GOOS == "linux") {
		t.Errorf("platform = %+v", out.Platform)
	}
	if out.Process.PID != os.Getpid() || out.Process.Goroutines == 0 || out.Process.HeapAllocBytes == 0 || out.Disks == nil {
		t.Errorf("process = %+v disks = %v", out.Process, out.Disks)
	}
	if _, err := time.Parse(time.RFC3339, out.SampledAt); err != nil {
		t.Errorf("sampled_at %q: %v", out.SampledAt, err)
	}
	if runtime.GOOS == "linux" && (out.CPU == nil || out.Memory == nil || out.Memory.TotalBytes == 0 || out.Load == nil) {
		t.Errorf("linux host sections missing: %s", w.Body.String())
	}
}
