//go:build linux

package server

import (
	"os"
	"syscall"
	"time"
)

func platformSample() hostSample { return readLinuxSample("/", os.Getenv) }

func rootPath() string { return "/" }

func diskUsage(path string) (diskStat, bool) {
	var fs syscall.Statfs_t
	var st syscall.Stat_t
	if syscall.Statfs(path, &fs) != nil || syscall.Stat(path, &st) != nil || fs.Blocks == 0 {
		return diskStat{}, false
	}
	bsize := uint64(fs.Bsize)
	return diskStat{dev: uint64(st.Dev), total: fs.Blocks * bsize, used: (fs.Blocks - fs.Bfree) * bsize, avail: fs.Bavail * bsize}, true
}

func processCPUTime() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}
