package server

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	resourceSampleInterval = 5 * time.Second
	resourcePrimeDelay     = time.Second
	// resourceMinSampleGap keeps two samples far enough apart for a CPU delta.
	resourceMinSampleGap = 500 * time.Millisecond
	// cgroupNoLimit: cgroup v1 reports "no limit" as a huge page-aligned number.
	cgroupNoLimit = uint64(1) << 60
)

var processStart = time.Now()

// systemResourcesResponse is one frame of GET /api/system/resources/ws: CPU,
// memory, disk, load, network and disk I/O (system_resources_io.go). Sections
// that could not be read are null; the shape never changes.
type systemResourcesResponse struct {
	SampledAt         string             `json:"sampled_at"`
	AgeSeconds        float64            `json:"age_seconds"`
	IntervalSeconds   int                `json:"interval_seconds"`
	Platform          resourcePlatform   `json:"platform"`
	CPU               *resourceCPU       `json:"cpu"`
	Load              *resourceLoad      `json:"load"`
	Memory            *resourceMemory    `json:"memory"`
	Disks             []resourceDisk     `json:"disks"`
	Network           *resourceNetwork   `json:"network"`
	DiskIO            *resourceDiskIO    `json:"disk_io"`
	Container         *resourceContainer `json:"container"`
	Process           resourceProcess    `json:"process"`
	HostUptimeSeconds *int64             `json:"host_uptime_seconds"`

	at time.Time
}

type resourcePlatform struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Supported bool   `json:"supported"`
}

type resourceCPU struct {
	Percent *float64 `json:"percent"`
	Cores   int      `json:"cores"`
}

type resourceLoad struct {
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
}

type resourceMemory struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	Percent        float64 `json:"percent"`
	SwapTotalBytes uint64  `json:"swap_total_bytes"`
	SwapUsedBytes  uint64  `json:"swap_used_bytes"`
}

type resourceDisk struct {
	ID         string  `json:"id"`
	Path       string  `json:"path"`
	TotalBytes uint64  `json:"total_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	FreeBytes  uint64  `json:"free_bytes"`
	Percent    float64 `json:"percent"`
}

type resourceContainer struct {
	Runtime          string   `json:"runtime"`
	CgroupVersion    int      `json:"cgroup_version"`
	MemoryLimitBytes *uint64  `json:"memory_limit_bytes"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryPercent    *float64 `json:"memory_percent"`
	CPULimitCores    *float64 `json:"cpu_limit_cores"`
	CPUPercent       *float64 `json:"cpu_percent"`
}

type resourceProcess struct {
	PID            int      `json:"pid"`
	UptimeSeconds  int64    `json:"uptime_seconds"`
	Goroutines     uint64   `json:"goroutines"`
	GoMaxProcs     int      `json:"gomaxprocs"`
	HeapAllocBytes uint64   `json:"heap_alloc_bytes"`
	GoSysBytes     uint64   `json:"go_sys_bytes"`
	RSSBytes       *uint64  `json:"rss_bytes"`
	CPUPercent     *float64 `json:"cpu_percent"`
	GoVersion      string   `json:"go_version"`
}

// ---- parsers (pure; no build tag so they are tested on every OS) ----

type cpuTimes struct{ total, idle uint64 }

// parseProcStat reads the aggregate "cpu" line of /proc/stat.
func parseProcStat(data []byte) (cpuTimes, bool) {
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var t cpuTimes
		// user nice system idle iowait irq softirq steal; guest time is
		// already part of user, so the two guest columns are left out.
		for i, s := range f[1:min(len(f), 9)] {
			v, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			t.total += v
			if i == 3 || i == 4 {
				t.idle += v
			}
		}
		return t, true
	}
	return cpuTimes{}, false
}

// cpuPercent is the busy share between two samples; ok is false when the
// counters did not advance or went backwards.
func cpuPercent(prev, cur cpuTimes) (float64, bool) {
	if cur.total <= prev.total || cur.idle < prev.idle {
		return 0, false
	}
	total := float64(cur.total - prev.total)
	idle := float64(cur.idle - prev.idle)
	return clampPercent((total - idle) / total * 100), true
}

type memInfo struct{ total, available, swapTotal, swapFree uint64 }

func parseMeminfo(data []byte) (memInfo, bool) {
	kv := map[string]uint64{}
	for line := range strings.Lines(string(data)) {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			v *= 1024
		}
		kv[name] = v
	}
	m := memInfo{total: kv["MemTotal"], swapTotal: kv["SwapTotal"], swapFree: kv["SwapFree"]}
	if m.total == 0 {
		return memInfo{}, false
	}
	if a, ok := kv["MemAvailable"]; ok {
		m.available = a
	} else { // kernels before 3.14
		m.available = kv["MemFree"] + kv["Buffers"] + kv["Cached"]
	}
	m.available = min(m.available, m.total)
	m.swapFree = min(m.swapFree, m.swapTotal)
	return m, true
}

func parseLoadavg(data []byte) (resourceLoad, bool) {
	f := strings.Fields(string(data))
	if len(f) < 3 {
		return resourceLoad{}, false
	}
	var v [3]float64
	for i := range v {
		x, err := strconv.ParseFloat(f[i], 64)
		if err != nil || x < 0 || math.IsInf(x, 0) || math.IsNaN(x) {
			return resourceLoad{}, false
		}
		v[i] = x
	}
	return resourceLoad{Load1: v[0], Load5: v[1], Load15: v[2]}, true
}

func parseUptime(data []byte) (int64, bool) {
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return 0, false
	}
	x, err := strconv.ParseFloat(f[0], 64)
	if err != nil || x < 0 || math.IsInf(x, 0) || math.IsNaN(x) {
		return 0, false
	}
	return int64(x), true
}

// parseProcSelfCgroup returns the cgroup v2 path ("0::/path") and the v1
// path of each controller ("4:memory:/path", "3:cpu,cpuacct:/path").
func parseProcSelfCgroup(data []byte) (v2 string, hasV2 bool, v1 map[string]string) {
	v1 = map[string]string{}
	for line := range strings.Lines(string(data)) {
		p := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(p) != 3 {
			continue
		}
		if p[0] == "0" && p[1] == "" {
			v2, hasV2 = p[2], true
			continue
		}
		for c := range strings.SplitSeq(p[1], ",") {
			v1[c] = p[2]
		}
	}
	return v2, hasV2, v1
}

// parseCgroupLimit reads memory.max (v2: a number or "max") and
// memory.limit_in_bytes (v1: a number, huge when unlimited).
func parseCgroupLimit(data []byte) (limit uint64, limited, ok bool) {
	s := strings.TrimSpace(string(data))
	if s == "max" || s == "-1" {
		return 0, false, true
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false, false
	}
	if v == 0 || v >= cgroupNoLimit {
		return 0, false, true
	}
	return v, true, true
}

// parseCPUMax reads cgroup v2 cpu.max: "<quota|max> <period>".
func parseCPUMax(data []byte) (cores float64, limited, ok bool) {
	f := strings.Fields(string(data))
	if len(f) != 2 {
		return 0, false, false
	}
	if f[0] == "max" {
		return 0, false, true
	}
	return cpuQuotaCores(f[0], f[1])
}

// cpuQuotaCores turns a CFS quota and period (v1: cpu.cfs_quota_us, -1 when
// unlimited, and cpu.cfs_period_us) into a number of cores.
func cpuQuotaCores(quota, period string) (cores float64, limited, ok bool) {
	q, err1 := strconv.ParseInt(strings.TrimSpace(quota), 10, 64)
	p, err2 := strconv.ParseInt(strings.TrimSpace(period), 10, 64)
	if err1 != nil || err2 != nil || p <= 0 {
		return 0, false, false
	}
	if q <= 0 {
		return 0, false, true
	}
	return float64(q) / float64(p), true, true
}

// parseKeyedUint reads one "<key> <number>" line of a flat-keyed cgroup file
// (memory.stat, cpu.stat).
func parseKeyedUint(data []byte, key string) (uint64, bool) {
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == key {
			v, err := strconv.ParseUint(f[1], 10, 64)
			return v, err == nil
		}
	}
	return 0, false
}

func parseUintFile(data []byte) (uint64, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return v, err == nil
}

// ---- Linux readers. root is "/" in production and a fixture in tests. ----

type cgroupSample struct {
	version      int
	memLimit     uint64
	memLimited   bool
	memUsed      uint64
	memOK        bool
	cpuCores     float64
	cpuLimited   bool
	cpuUsageUsec uint64
	cpuOK        bool
}

type hostSample struct {
	supported bool
	cpu       cpuTimes
	cpuOK     bool
	mem       *memInfo
	load      *resourceLoad
	uptime    *int64
	cgroup    *cgroupSample
	runtime   string
	rss       *uint64
	net       *netSample     // nil: no interface to count
	diskIO    []diskIODevice // nil: no whole disk
	tcp       *tcpSample
}

func readRooted(root, name string) ([]byte, bool) {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	return b, err == nil
}

// cgroupDirs lists the directories to read for a cgroup path, innermost
// first, ending at the mount point. A container with its own cgroup
// namespace sees "/" and reads the mount point; one that sees the host path
// (cgroup v1 in Docker) has only its own group mounted there, so directories
// that do not exist are skipped.
func cgroupDirs(root, mount, path string) []string {
	base := filepath.Join(root, filepath.FromSlash(mount))
	var dirs []string
	clean := filepath.Clean("/" + path)
	for {
		dir := filepath.Join(base, clean)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			dirs = append(dirs, dir)
		}
		if clean == string(filepath.Separator) || clean == "." || clean == "/" {
			break
		}
		clean = filepath.Dir(clean)
	}
	return dirs
}

func readFileIn(dir, name string) ([]byte, bool) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return b, err == nil
}

// readCgroup reads the memory and CPU limits and usage of this process's
// cgroup. Limits are the tightest of the group and its ancestors; usage is
// the innermost group that reports it. nil means no cgroup data (the process
// runs in the root cgroup of a cgroup v2 host).
func readCgroup(root string) *cgroupSample {
	procCgroup, ok := readRooted(root, "proc/self/cgroup")
	if !ok {
		return nil
	}
	v2Path, hasV2, v1 := parseProcSelfCgroup(procCgroup)
	c := &cgroupSample{}
	if _, unified := readRooted(root, "sys/fs/cgroup/cgroup.controllers"); unified && hasV2 {
		c.version = 2
		for _, dir := range cgroupDirs(root, "sys/fs/cgroup", v2Path) {
			if b, ok := readFileIn(dir, "memory.max"); ok {
				c.tightenMemory(parseCgroupLimit(b))
			}
			if b, ok := readFileIn(dir, "cpu.max"); ok {
				c.tightenCPU(parseCPUMax(b))
			}
			if !c.memOK {
				if b, ok := readFileIn(dir, "memory.current"); ok {
					if used, ok := parseUintFile(b); ok {
						stat, _ := readFileIn(dir, "memory.stat")
						inactive, _ := parseKeyedUint(stat, "inactive_file")
						c.memUsed, c.memOK = used-min(used, inactive), true
					}
				}
			}
			// The root cgroup of a host has a cpu.stat for the whole machine;
			// only non-root groups have cgroup.events.
			if !c.cpuOK && fileExists(filepath.Join(dir, "cgroup.events")) {
				if b, ok := readFileIn(dir, "cpu.stat"); ok {
					c.cpuUsageUsec, c.cpuOK = parseKeyedUint(b, "usage_usec")
				}
			}
		}
	} else {
		c.version = 1
		for _, dir := range cgroupDirs(root, "sys/fs/cgroup/memory", v1["memory"]) {
			if b, ok := readFileIn(dir, "memory.limit_in_bytes"); ok {
				c.tightenMemory(parseCgroupLimit(b))
			}
			if !c.memOK {
				if b, ok := readFileIn(dir, "memory.usage_in_bytes"); ok {
					if used, ok := parseUintFile(b); ok {
						stat, _ := readFileIn(dir, "memory.stat")
						inactive, _ := parseKeyedUint(stat, "total_inactive_file")
						c.memUsed, c.memOK = used-min(used, inactive), true
					}
				}
			}
		}
		for _, dir := range cgroupDirs(root, "sys/fs/cgroup/cpu", v1["cpu"]) {
			q, ok1 := readFileIn(dir, "cpu.cfs_quota_us")
			p, ok2 := readFileIn(dir, "cpu.cfs_period_us")
			if ok1 && ok2 {
				c.tightenCPU(cpuQuotaCores(string(q), string(p)))
			}
		}
		for _, dir := range cgroupDirs(root, "sys/fs/cgroup/cpuacct", v1["cpuacct"]) {
			if b, ok := readFileIn(dir, "cpuacct.usage"); ok && !c.cpuOK {
				if ns, ok := parseUintFile(b); ok {
					c.cpuUsageUsec, c.cpuOK = ns/1000, true
				}
			}
		}
	}
	if !c.memOK && !c.memLimited && !c.cpuLimited && !c.cpuOK {
		return nil
	}
	return c
}

func (c *cgroupSample) tightenMemory(limit uint64, limited, ok bool) {
	if ok && limited && (!c.memLimited || limit < c.memLimit) {
		c.memLimit, c.memLimited = limit, true
	}
}

func (c *cgroupSample) tightenCPU(cores float64, limited, ok bool) {
	if ok && limited && (!c.cpuLimited || cores < c.cpuCores) {
		c.cpuCores, c.cpuLimited = cores, true
	}
}

// containerRuntime names the container runtime, "" when none is detected.
func containerRuntime(root string, procCgroup []byte, getenv func(string) string) string {
	switch {
	case getenv("KUBERNETES_SERVICE_HOST") != "":
		return "kubernetes"
	case fileExists(filepath.Join(root, ".dockerenv")):
		return "docker"
	case fileExists(filepath.Join(root, "run", ".containerenv")):
		return "podman"
	case bytes.Contains(procCgroup, []byte("kubepods")):
		return "kubernetes"
	case bytes.Contains(procCgroup, []byte("docker")):
		return "docker"
	case bytes.Contains(procCgroup, []byte("libpod")):
		return "podman"
	}
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// readLinuxSample reads every /proc and cgroup source under root.
func readLinuxSample(root string, getenv func(string) string) hostSample {
	h := hostSample{supported: true}
	if b, ok := readRooted(root, "proc/stat"); ok {
		h.cpu, h.cpuOK = parseProcStat(b)
	}
	if b, ok := readRooted(root, "proc/meminfo"); ok {
		if m, ok := parseMeminfo(b); ok {
			h.mem = &m
		}
	}
	if b, ok := readRooted(root, "proc/loadavg"); ok {
		if l, ok := parseLoadavg(b); ok {
			h.load = &l
		}
	}
	if b, ok := readRooted(root, "proc/uptime"); ok {
		if u, ok := parseUptime(b); ok {
			h.uptime = &u
		}
	}
	if b, ok := readRooted(root, "proc/self/statm"); ok {
		if f := strings.Fields(string(b)); len(f) >= 2 {
			if pages, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				rss := pages * uint64(os.Getpagesize())
				h.rss = &rss
			}
		}
	}
	h.net, h.diskIO, h.tcp = readNet(root), readDiskIO(root), readTCP(root)
	h.cgroup = readCgroup(root)
	procCgroup, _ := readRooted(root, "proc/self/cgroup")
	h.runtime = containerRuntime(root, procCgroup, getenv)
	return h
}

// ---- sampler ----

// diskStat is one filesystem as df reports it: used = total - free, and avail
// is what an unprivileged user can still write. dev identifies the filesystem.
type diskStat struct{ dev, total, used, avail uint64 }

type resourcePoint struct {
	at        time.Time
	cpu       cpuTimes
	cpuOK     bool
	cgCPUUsec uint64
	cgCPUOK   bool
	procCPU   time.Duration
	procCPUOK bool
	net, disk map[string]ioCounter // nil: the sample had no such section
	tcp       *tcpSample
}

// resourceSampler keeps the latest snapshot. Its zero value is ready to use.
type resourceSampler struct {
	dataDir string // the ARTEX data directory; "" leaves the "data" disk out
	rootDir string // "" uses the platform's root (rootPath)

	// Test seams; the zero value uses the platform implementation and
	// resourceSampleInterval.
	pushEvery time.Duration
	collect   func() hostSample
	disk      func(path string) (diskStat, bool)
	procCPU   func() (time.Duration, bool)
	now       func() time.Time

	once sync.Once
	mu   sync.Mutex // one sample at a time; guards prev
	prev *resourcePoint
	snap atomic.Pointer[systemResourcesResponse]
}

func (rs *resourceSampler) clock() time.Time {
	if rs.now != nil {
		return rs.now()
	}
	return time.Now()
}

// run samples until ctx is done: at once, again after resourcePrimeDelay so
// the first CPU percentage arrives quickly, then every resourceSampleInterval.
func (rs *resourceSampler) run(ctx context.Context) {
	rs.sample()
	t := time.NewTimer(resourcePrimeDelay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rs.sample()
		t.Reset(resourceSampleInterval)
	}
}

// current returns the latest snapshot without waiting for a sample, except
// for the very first call, which takes one (file reads only, no sleep).
func (rs *resourceSampler) current(ctx context.Context) systemResourcesResponse {
	if ctx != nil {
		rs.once.Do(func() { go rs.run(ctx) })
	}
	snap := rs.snap.Load()
	if snap == nil {
		snap = rs.sample()
	}
	out := *snap
	out.AgeSeconds = round1(math.Max(0, rs.clock().Sub(snap.at).Seconds()))
	return out
}

func (rs *resourceSampler) sample() *systemResourcesResponse {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	now := rs.clock()
	if snap := rs.snap.Load(); snap != nil && now.Sub(snap.at) < resourceMinSampleGap {
		return snap
	}
	collect, disk, procCPU := rs.collect, rs.disk, rs.procCPU
	if collect == nil {
		collect = platformSample
	}
	if disk == nil {
		disk = diskUsage
	}
	if procCPU == nil {
		procCPU = processCPUTime
	}
	h := collect()
	cur := &resourcePoint{at: now, cpu: h.cpu, cpuOK: h.cpuOK}
	prev := rs.prev
	var wall float64
	if prev != nil {
		wall = now.Sub(prev.at).Seconds()
	}

	out := &systemResourcesResponse{
		SampledAt:         now.UTC().Format(time.RFC3339),
		IntervalSeconds:   int(resourceSampleInterval / time.Second),
		Platform:          resourcePlatform{OS: runtime.GOOS, Arch: runtime.GOARCH, Supported: h.supported},
		Load:              h.load,
		Disks:             []resourceDisk{},
		HostUptimeSeconds: h.uptime,
		at:                now,
	}
	cores := runtime.NumCPU()
	if h.cpuOK {
		out.CPU = &resourceCPU{Cores: cores}
		if prev != nil && prev.cpuOK {
			if p, ok := cpuPercent(prev.cpu, h.cpu); ok {
				out.CPU.Percent = ptr(round1(p))
			}
		}
	}
	if m := h.mem; m != nil {
		used := m.total - m.available
		out.Memory = &resourceMemory{
			TotalBytes: m.total, UsedBytes: used, AvailableBytes: m.available,
			Percent:        round1(clampPercent(float64(used) / float64(m.total) * 100)),
			SwapTotalBytes: m.swapTotal, SwapUsedBytes: m.swapTotal - m.swapFree,
		}
	}
	if c := h.cgroup; c != nil {
		rc := &resourceContainer{Runtime: h.runtime, CgroupVersion: c.version}
		// A limit above the machine's memory does not bind.
		limited := c.memLimited && (h.mem == nil || c.memLimit < h.mem.total)
		if limited {
			rc.MemoryLimitBytes = ptr(c.memLimit)
		}
		if c.memOK {
			rc.MemoryUsedBytes = ptr(c.memUsed)
			if limited {
				rc.MemoryPercent = ptr(round1(clampPercent(float64(c.memUsed) / float64(c.memLimit) * 100)))
			}
		}
		capacity := float64(cores)
		if c.cpuLimited {
			rc.CPULimitCores = ptr(math.Round(c.cpuCores*100) / 100)
			capacity = math.Min(capacity, c.cpuCores)
		}
		cur.cgCPUUsec, cur.cgCPUOK = c.cpuUsageUsec, c.cpuOK
		if c.cpuOK && prev != nil && prev.cgCPUOK && wall > 0 && c.cpuUsageUsec >= prev.cgCPUUsec && capacity > 0 {
			used := float64(c.cpuUsageUsec-prev.cgCPUUsec) / 1e6
			rc.CPUPercent = ptr(round1(clampPercent(used / (wall * capacity) * 100)))
		}
		out.Container = rc
	}
	seen := map[uint64]bool{}
	rootDir := rs.rootDir
	if rootDir == "" {
		rootDir = rootPath()
	}
	for _, d := range []struct{ id, path string }{{"data", rs.dataDir}, {"root", rootDir}} {
		if d.path == "" {
			continue
		}
		st, ok := disk(d.path)
		// The data directory on the root filesystem is one entry, not two.
		if !ok || st.total == 0 || seen[st.dev] {
			continue
		}
		seen[st.dev] = true
		pct := 0.0
		if st.used+st.avail > 0 {
			pct = float64(st.used) / float64(st.used+st.avail) * 100
		}
		abs, err := filepath.Abs(d.path)
		if err != nil {
			abs = d.path
		}
		out.Disks = append(out.Disks, resourceDisk{ID: d.id, Path: abs, TotalBytes: st.total, UsedBytes: st.used,
			FreeBytes: st.avail, Percent: round1(clampPercent(pct))})
	}

	out.Network, cur.net = networkSection(h, prev, wall)
	out.DiskIO, cur.disk = diskIOSection(h.diskIO, prev, wall)
	cur.tcp = h.tcp

	out.Process = resourceProcess{
		PID:           os.Getpid(),
		UptimeSeconds: int64(now.Sub(processStart).Seconds()),
		GoMaxProcs:    runtime.GOMAXPROCS(0),
		RSSBytes:      h.rss,
		GoVersion:     runtime.Version(),
	}
	out.Process.Goroutines, out.Process.HeapAllocBytes, out.Process.GoSysBytes = goRuntimeStats()
	if d, ok := procCPU(); ok {
		cur.procCPU, cur.procCPUOK = d, true
		if prev != nil && prev.procCPUOK && wall > 0 && d >= prev.procCPU {
			// Share of one core, as top shows it: above 100 on several cores.
			out.Process.CPUPercent = ptr(round1((d - prev.procCPU).Seconds() / wall * 100))
		}
	}
	rs.prev = cur
	rs.snap.Store(out)
	return out
}

// goRuntimeStats reads runtime/metrics, which does not stop the world
// (runtime.ReadMemStats does).
func goRuntimeStats() (goroutines, heapAlloc, sys uint64) {
	s := []metrics.Sample{
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(s)
	v := func(i int) uint64 {
		if s[i].Value.Kind() == metrics.KindUint64 {
			return s[i].Value.Uint64()
		}
		return 0
	}
	return v(0), v(1), v(2)
}

func clampPercent(p float64) float64 {
	if math.IsNaN(p) {
		return 0
	}
	return math.Max(0, math.Min(100, p))
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

func ptr[T any](v T) *T { return &v }
