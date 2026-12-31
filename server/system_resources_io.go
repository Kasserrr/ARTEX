package server

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Network, disk I/O and TCP sections of the system resource frame
// (system_resources.go). Parsers and readers take the filesystem root, so they
// are tested on every OS.

const (
	// resourceMaxIfaces and resourceMaxDevices bound the names listed in a
	// frame. Totals and counts always cover everything that was counted.
	resourceMaxIfaces  = 8
	resourceMaxDevices = 8
	// /proc/diskstats counts 512-byte sectors whatever the device's block size.
	diskSectorBytes = 512
)

// resourceNetwork is the traffic that crosses the boundary of the machine, or
// of the container when the server only sees a container's network namespace.
type resourceNetwork struct {
	// Scope is "host" or "container"; see networkSection.
	Scope string `json:"scope"`
	// Rates over the last sampling interval; null until there are two samples.
	RxBytesPerSec *uint64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec *uint64 `json:"tx_bytes_per_sec"`
	// Counters of the counted interfaces since they came up.
	RxBytes        uint64             `json:"rx_bytes"`
	TxBytes        uint64             `json:"tx_bytes"`
	InterfaceCount int                `json:"interface_count"`
	ActiveCount    int                `json:"active_count"`
	Interfaces     []resourceNetIface `json:"interfaces"`
	TCP            *resourceTCP       `json:"tcp"`
}

type resourceNetIface struct {
	Name          string  `json:"name"`
	Up            bool    `json:"up"`
	RxBytesPerSec *uint64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec *uint64 `json:"tx_bytes_per_sec"`
	RxBytes       uint64  `json:"rx_bytes"`
	TxBytes       uint64  `json:"tx_bytes"`
}

// resourceTCP is the kernel's own TCP counters for the network namespace, IPv4
// and IPv6 together. Opens are connections per second, with one decimal.
type resourceTCP struct {
	Established        uint64   `json:"established"`
	ActiveOpensPerSec  *float64 `json:"active_opens_per_sec"`
	PassiveOpensPerSec *float64 `json:"passive_opens_per_sec"`
}

// resourceDiskIO is the throughput of the machine's whole disks. Block device
// counters are not namespaced: inside a container this is still the host.
type resourceDiskIO struct {
	ReadBytesPerSec  *uint64  `json:"read_bytes_per_sec"`
	WriteBytesPerSec *uint64  `json:"write_bytes_per_sec"`
	ReadBytes        uint64   `json:"read_bytes"`
	WriteBytes       uint64   `json:"write_bytes"`
	DeviceCount      int      `json:"device_count"`
	Devices          []string `json:"devices"`
}

// ---- parsers ----

type netDevRow struct {
	name   string
	rx, tx uint64
}

// parseProcNetDev reads /proc/net/dev: two header lines, then one
// "name: <8 receive counters> <8 transmit counters>" line per interface. The
// name may be glued to the first counter ("eth0:1234").
func parseProcNetDev(data []byte) []netDevRow {
	var rows []netDevRow
	for line := range strings.Lines(string(data)) {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if name = strings.TrimSpace(name); name == "" || len(f) < 16 {
			continue
		}
		rx, err1 := strconv.ParseUint(f[0], 10, 64)
		tx, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rows = append(rows, netDevRow{name: name, rx: rx, tx: tx})
	}
	return rows
}

type diskStatRow struct {
	name                      string
	readSectors, wroteSectors uint64
}

// parseProcDiskstats reads /proc/diskstats: "major minor name" and at least
// eleven counters, of which the third is sectors read and the seventh sectors
// written. Shorter lines (partitions of 2.4 kernels) are skipped.
func parseProcDiskstats(data []byte) []diskStatRow {
	var rows []diskStatRow
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 14 {
			continue
		}
		r, err1 := strconv.ParseUint(f[5], 10, 64)
		w, err2 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rows = append(rows, diskStatRow{name: f[2], readSectors: r, wroteSectors: w})
	}
	return rows
}

type tcpSample struct{ established, activeOpens, passiveOpens uint64 }

// parseProcNetSnmp reads the "Tcp:" pair of /proc/net/snmp: a line of column
// names and a line of values. Columns are found by name; MaxConn is -1.
func parseProcNetSnmp(data []byte) (tcpSample, bool) {
	var header []string
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "Tcp:" {
			continue
		}
		if header == nil {
			header = f
			continue
		}
		var t tcpSample
		found := 0
		for i, name := range header[:min(len(header), len(f))] {
			var dst *uint64
			switch name {
			case "CurrEstab":
				dst = &t.established
			case "ActiveOpens":
				dst = &t.activeOpens
			case "PassiveOpens":
				dst = &t.passiveOpens
			default:
				continue
			}
			v, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				return tcpSample{}, false
			}
			*dst = v
			found++
		}
		if found != 3 {
			return tcpSample{}, false
		}
		return t, true
	}
	return tcpSample{}, false
}

// ---- readers ----

// netTier says how the counted interfaces were chosen.
type netTier int

const (
	// netTierPhysical: interfaces backed by a device, the machine's NICs.
	netTierPhysical netTier = iota + 1
	// netTierNamespace: no NIC in this network namespace (a container); its
	// own interfaces, without bridges, overlays and tunnels.
	netTierNamespace
	// netTierAll: nothing else is left; every interface but loopback.
	netTierAll
)

type netIface struct {
	name   string
	rx, tx uint64
	up     bool
}

type netSample struct {
	tier   netTier
	ifaces []netIface // the counted ones, by name
}

// stackedIfacePrefixes name interfaces whose traffic also passes another
// interface of the same namespace: bridges and their ports, overlays, tunnels,
// bonds. Only used when no interface has a device (netTierNamespace).
var stackedIfacePrefixes = []string{
	"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "cilium", "lxc", "lxdbr", "podman", "kube-",
	"tunl", "sit", "ip6tnl", "ip6gre", "gre", "erspan", "ip_vti", "ip6_vti", "vxlan", "geneve",
	"tun", "tap", "wg", "tailscale", "dummy", "ifb", "bond", "team",
}

func stackedIfaceName(name string) bool {
	for _, p := range stackedIfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// sysfsValue reads a one-line sysfs attribute; "" when it cannot be read.
func sysfsValue(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// readNet reads /proc/net/dev and chooses the interfaces to count, so that a
// packet is counted once however many bridges, veth pairs and tunnels it
// passes on its way:
//
//  1. Interfaces with /sys/class/net/<name>/device are NICs (PCI, virtio, USB,
//     vmbus). When there is one, only NICs count: all traffic that enters or
//     leaves the machine passes one of them. A NIC whose master is itself a
//     NIC is that master's data path (an SR-IOV function under a Hyper-V
//     netvsc) and is left out; the slaves of a bond or bridge are counted,
//     their master is not.
//  2. Without a NIC this is a container's network namespace: every interface
//     counts except the stacked ones (stackedIfacePrefixes).
//  3. If that leaves nothing, every interface but loopback counts.
//
// nil means /proc/net/dev is unreadable or there is no interface to count.
func readNet(root string) *netSample {
	b, ok := readRooted(root, "proc/net/dev")
	if !ok {
		return nil
	}
	sys := filepath.Join(root, "sys", "class", "net")
	var physical, named, all []netIface
	for _, r := range parseProcNetDev(b) {
		dir := filepath.Join(sys, r.name)
		if r.name == "lo" || sysfsValue(dir, "type") == "772" { // ARPHRD_LOOPBACK
			continue
		}
		// veth, tun and some virtual NICs report "unknown" while they work.
		state := sysfsValue(dir, "operstate")
		it := netIface{name: r.name, rx: r.rx, tx: r.tx, up: state == "" || state == "up" || state == "unknown"}
		all = append(all, it)
		switch {
		case fileExists(filepath.Join(dir, "device")):
			if !fileExists(filepath.Join(dir, "master", "device")) {
				physical = append(physical, it)
			}
		case !stackedIfaceName(r.name):
			named = append(named, it)
		}
	}
	n := &netSample{tier: netTierPhysical, ifaces: physical}
	if len(n.ifaces) == 0 {
		n.tier, n.ifaces = netTierNamespace, named
	}
	if len(n.ifaces) == 0 {
		n.tier, n.ifaces = netTierAll, all
	}
	if len(n.ifaces) == 0 {
		return nil
	}
	slices.SortFunc(n.ifaces, func(a, b netIface) int { return strings.Compare(a.name, b.name) })
	return n
}

// diskIODevice is one whole disk with its cumulative bytes.
type diskIODevice struct {
	name        string
	read, wrote uint64
}

var (
	// wholeDiskName matches whole disks by name, for a system without /sys/block.
	wholeDiskName = regexp.MustCompile(`^(?:(?:s|h|v|xv)d[a-z]+|nvme\d+n\d+|mmcblk\d+)$`)
	// skippedDiskName matches devices that never count: optical and floppy
	// drives, and the per-path devices of NVMe multipath, whose I/O the
	// namespace device (nvme0n1) already reports.
	skippedDiskName = regexp.MustCompile(`^(?:sr\d+|fd\d+|nvme\d+c\d+n\d+)$`)
)

// readDiskIO reads /proc/diskstats and keeps the whole disks, so that I/O is
// counted once: a partition repeats its disk, and a stacked device (LVM, LUKS,
// RAID, loop, zram) repeats the disks below it. A whole disk has a
// /sys/block/<name> directory with a device link; partitions are not in
// /sys/block and stacked devices have no device. Without /sys/block the name
// decides. nil means no data.
func readDiskIO(root string) []diskIODevice {
	b, ok := readRooted(root, "proc/diskstats")
	if !ok {
		return nil
	}
	sys := filepath.Join(root, "sys", "block")
	haveSys := fileExists(sys)
	var devs []diskIODevice
	for _, r := range parseProcDiskstats(b) {
		if skippedDiskName.MatchString(r.name) {
			continue
		}
		if haveSys {
			// sysfs spells the "/" of names such as cciss/c0d0 as "!".
			if !fileExists(filepath.Join(sys, strings.ReplaceAll(r.name, "/", "!"), "device")) {
				continue
			}
		} else if !wholeDiskName.MatchString(r.name) {
			continue
		}
		devs = append(devs, diskIODevice{name: r.name, read: r.readSectors * diskSectorBytes, wrote: r.wroteSectors * diskSectorBytes})
	}
	slices.SortFunc(devs, func(a, b diskIODevice) int { return strings.Compare(a.name, b.name) })
	return devs
}

func readTCP(root string) *tcpSample {
	b, ok := readRooted(root, "proc/net/snmp")
	if !ok {
		return nil
	}
	t, ok := parseProcNetSnmp(b)
	if !ok {
		return nil
	}
	return &t
}

// ---- sections ----

// ioCounter is a pair of cumulative byte counters: received and sent of an
// interface, read and written of a disk.
type ioCounter struct{ in, out uint64 }

func ratePerSec(delta uint64, wall float64) *uint64 {
	return ptr(uint64(math.Round(float64(delta) / wall)))
}

// networkSection builds the network section and the counters to keep for the
// next sample. Rates are the sum of what each interface gained since prev: an
// interface that is new, or whose counter went backwards (it was recreated),
// adds nothing for this interval instead of a spike, and one that is gone
// takes nothing away.
func networkSection(h hostSample, prev *resourcePoint, wall float64) (*resourceNetwork, map[string]ioCounter) {
	n := h.net
	if n == nil {
		return nil, nil
	}
	out := &resourceNetwork{Scope: "host", InterfaceCount: len(n.ifaces), Interfaces: []resourceNetIface{}}
	// Without a NIC in sight, a server in a container sees the container's
	// traffic only. With host networking it sees the NICs and reports the host.
	if n.tier != netTierPhysical && h.runtime != "" {
		out.Scope = "container"
	}
	cur := make(map[string]ioCounter, len(n.ifaces))
	timed := prev != nil && prev.net != nil && wall > 0
	var rx, tx uint64
	for _, it := range n.ifaces {
		cur[it.name] = ioCounter{in: it.rx, out: it.tx}
		out.RxBytes += it.rx
		out.TxBytes += it.tx
		if it.up {
			out.ActiveCount++
		}
		row := resourceNetIface{Name: it.name, Up: it.up, RxBytes: it.rx, TxBytes: it.tx}
		if timed {
			if p, ok := prev.net[it.name]; ok && it.rx >= p.in && it.tx >= p.out {
				rx += it.rx - p.in
				tx += it.tx - p.out
				row.RxBytesPerSec, row.TxBytesPerSec = ratePerSec(it.rx-p.in, wall), ratePerSec(it.tx-p.out, wall)
			}
		}
		if len(out.Interfaces) < resourceMaxIfaces {
			out.Interfaces = append(out.Interfaces, row)
		}
	}
	if timed {
		out.RxBytesPerSec, out.TxBytesPerSec = ratePerSec(rx, wall), ratePerSec(tx, wall)
	}
	if t := h.tcp; t != nil {
		out.TCP = &resourceTCP{Established: t.established}
		if prev != nil && prev.tcp != nil && wall > 0 && t.activeOpens >= prev.tcp.activeOpens && t.passiveOpens >= prev.tcp.passiveOpens {
			out.TCP.ActiveOpensPerSec = ptr(round1(float64(t.activeOpens-prev.tcp.activeOpens) / wall))
			out.TCP.PassiveOpensPerSec = ptr(round1(float64(t.passiveOpens-prev.tcp.passiveOpens) / wall))
		}
	}
	return out, cur
}

// diskIOSection is networkSection for the whole disks.
func diskIOSection(devs []diskIODevice, prev *resourcePoint, wall float64) (*resourceDiskIO, map[string]ioCounter) {
	if len(devs) == 0 {
		return nil, nil
	}
	out := &resourceDiskIO{DeviceCount: len(devs), Devices: []string{}}
	cur := make(map[string]ioCounter, len(devs))
	timed := prev != nil && prev.disk != nil && wall > 0
	var rd, wr uint64
	for _, d := range devs {
		cur[d.name] = ioCounter{in: d.read, out: d.wrote}
		out.ReadBytes += d.read
		out.WriteBytes += d.wrote
		if len(out.Devices) < resourceMaxDevices {
			out.Devices = append(out.Devices, d.name)
		}
		if timed {
			if p, ok := prev.disk[d.name]; ok && d.read >= p.in && d.wrote >= p.out {
				rd += d.read - p.in
				wr += d.wrote - p.out
			}
		}
	}
	if timed {
		out.ReadBytesPerSec, out.WriteBytesPerSec = ratePerSec(rd, wall), ratePerSec(wr, wall)
	}
	return out, cur
}
