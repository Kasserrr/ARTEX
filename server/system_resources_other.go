//go:build !linux

package server

import "time"

// Host metrics, network and disk I/O included, are read from /proc, /sys and
// cgroups, which only Linux has. Other systems report the Go process only
// (platform.supported = false).
func platformSample() hostSample { return hostSample{} }

func rootPath() string { return "" }

func diskUsage(string) (diskStat, bool) { return diskStat{}, false }

func processCPUTime() (time.Duration, bool) { return 0, false }
