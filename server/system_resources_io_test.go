package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const netDevHeader = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
`

// The Tcp pair of a Linux 6.8 host, after the Ip pair that precedes it.
const netSnmpFixture = `Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 4242
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 1207 88 12 30 42 900000 800000 77 0 15 0
Udp: InDatagrams NoPorts
Udp: 5 6
`

func TestParseProcNetDev(t *testing.T) {
	t.Parallel()
	in := netDevHeader + `    lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0
  eth0: 5141075279 4000000 1 2 0 0 0 9 389165235 2000000 0 0 0 0 0 0
br-b9f8b7411a02:     112       2    0    0    0     0          0         0      126       1    0    0    0     0       0          0
wlan0:1234 1 0 0 0 0 0 0 5678 1 0 0 0 0 0 0
short0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
bad0: x 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0
bad1: 1 1 0 0 0 0 0 0 -1 1 0 0 0 0 0 0
no colon here
`
	want := []netDevRow{
		{"lo", 500, 500},
		{"eth0", 5141075279, 389165235},
		{"br-b9f8b7411a02", 112, 126},
		{"wlan0", 1234, 5678},
	}
	if got := parseProcNetDev([]byte(in)); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, empty := range []string{"", netDevHeader} {
		if got := parseProcNetDev([]byte(empty)); len(got) != 0 {
			t.Errorf("%q: %+v", empty, got)
		}
	}
}

func TestParseProcDiskstats(t *testing.T) {
	t.Parallel()
	in := ` 253       0 vda 95213 41241 10167572 21342 1160242 1386410 64898164 803217 0 512160 855123 1 2 3 4 5 6
   8       0 sda 1 2 30 4 5 6 70 8 9 10 11
   8       1 sda1 1 2 3 4
   8      16 sdb 1 2 x 4 5 6 7 8 9 10 11
`
	want := []diskStatRow{{"vda", 10167572, 64898164}, {"sda", 30, 70}}
	if got := parseProcDiskstats([]byte(in)); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseProcNetSnmp(t *testing.T) {
	t.Parallel()
	got, ok := parseProcNetSnmp([]byte(netSnmpFixture))
	if want := (tcpSample{established: 42, activeOpens: 1207, passiveOpens: 88}); !ok || got != want {
		t.Fatalf("got %+v ok=%v, want %+v", got, ok, want)
	}
	got, ok = parseProcNetSnmp([]byte("Tcp: CurrEstab PassiveOpens ActiveOpens\nTcp: 1 2 3\n"))
	if want := (tcpSample{established: 1, activeOpens: 3, passiveOpens: 2}); !ok || got != want {
		t.Fatalf("other order: got %+v ok=%v, want %+v", got, ok, want)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"no value line": "Tcp: CurrEstab PassiveOpens ActiveOpens\n",
		"no CurrEstab":  "Tcp: PassiveOpens ActiveOpens\nTcp: 2 3\n",
		"short values":  "Tcp: PassiveOpens ActiveOpens CurrEstab\nTcp: 2 3\n",
		"not a number":  "Tcp: CurrEstab PassiveOpens ActiveOpens\nTcp: 1 x 3\n",
		"other section": "Ip: CurrEstab PassiveOpens ActiveOpens\nIp: 1 2 3\n",
	} {
		if got, ok := parseProcNetSnmp([]byte(bad)); ok || got != (tcpSample{}) {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

// Which interfaces count: NICs, else the namespace's own ones, else all.
func TestSystemResourcesNetSelection(t *testing.T) {
	t.Parallel()
	const sys = "sys/class/net/"
	for _, tc := range []struct {
		name   string
		ifaces []string // in /proc/net/dev; nil: no such file
		files  map[string]string
		tier   netTier
		want   []string
		down   []string
	}{
		{name: "docker host", ifaces: []string{"lo", "veth1", "eth0", "docker0", "br-1"},
			files: map[string]string{sys + "eth0/device/uevent": "", sys + "docker0/operstate": "up"},
			tier:  netTierPhysical, want: []string{"eth0"}},
		{name: "container", ifaces: []string{"lo", "eth0"}, files: map[string]string{sys + "eth0/operstate": "up"},
			tier: netTierNamespace, want: []string{"eth0"}},
		{name: "docker in a container", ifaces: []string{"tunl0", "eth0", "docker0", "veth1"},
			files: map[string]string{sys + "eth0/operstate": "up"}, tier: netTierNamespace, want: []string{"eth0"}},
		{name: "bond", ifaces: []string{"bond0", "eno2", "eno1"},
			files: map[string]string{
				sys + "bond0/operstate":      "up",
				sys + "eno1/device/uevent":   "",
				sys + "eno1/master/ifindex":  "4",
				sys + "eno2/device/uevent":   "",
				sys + "eno2/master/ifindex":  "4",
				sys + "bond0/bonding/slaves": "eno1 eno2",
			},
			tier: netTierPhysical, want: []string{"eno1", "eno2"}},
		{name: "SR-IOV function under a netvsc", ifaces: []string{"eth0", "enP1s1"},
			files: map[string]string{
				sys + "eth0/device/uevent":          "",
				sys + "enP1s1/device/uevent":        "",
				sys + "enP1s1/master/device/uevent": "",
			},
			tier: netTierPhysical, want: []string{"eth0"}},
		{name: "only a tunnel", ifaces: []string{"lo", "wg0"}, tier: netTierAll, want: []string{"wg0"}},
		{name: "only loopback", ifaces: []string{"lo"}},
		{name: "no sysfs", ifaces: []string{"docker0", "eth0"}, tier: netTierNamespace, want: []string{"eth0"}},
		{name: "link state", ifaces: []string{"c0", "b0", "a0"},
			files: map[string]string{sys + "a0/operstate": "down\n", sys + "b0/operstate": "unknown\n", sys + "c0/operstate": "up\n"},
			tier:  netTierNamespace, want: []string{"a0", "b0", "c0"}, down: []string{"a0"}},
		{name: "loopback under another name", ifaces: []string{"lo0", "eth0"}, files: map[string]string{sys + "lo0/type": "772\n"},
			tier: netTierNamespace, want: []string{"eth0"}},
		{name: "no /proc/net/dev"},
	} {
		files := map[string]string{"etc/hostname": "x"}
		maps.Copy(files, tc.files)
		if tc.ifaces != nil {
			dev := netDevHeader
			for i, name := range tc.ifaces {
				dev += fmt.Sprintf("%6s: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n", name, 100+i, 200+i)
			}
			files["proc/net/dev"] = dev
		}
		n := readNet(writeTree(t, files))
		if tc.want == nil {
			if n != nil {
				t.Errorf("%s: %+v, want nil", tc.name, n)
			}
			continue
		}
		if n == nil {
			t.Errorf("%s: no data", tc.name)
			continue
		}
		var names, down []string
		for _, it := range n.ifaces {
			names = append(names, it.name)
			if !it.up {
				down = append(down, it.name)
			}
			i := uint64(slices.Index(tc.ifaces, it.name))
			if it.rx != 100+i || it.tx != 200+i {
				t.Errorf("%s: %s counts %d/%d", tc.name, it.name, it.rx, it.tx)
			}
		}
		if n.tier != tc.tier || !slices.Equal(names, tc.want) || !slices.Equal(down, tc.down) {
			t.Errorf("%s: tier %d %v down %v, want tier %d %v down %v", tc.name, n.tier, names, down, tc.tier, tc.want, tc.down)
		}
	}
}

// Which block devices count: whole disks only, by sysfs or else by name.
func TestSystemResourcesDiskIOSelection(t *testing.T) {
	t.Parallel()
	stats := func(names ...string) string {
		var b strings.Builder
		for i, n := range names {
			fmt.Fprintf(&b, " 8 %d %s 1 0 %d 0 1 0 %d 0 0 0 0\n", i, n, i+1, 2*(i+1))
		}
		return b.String()
	}
	names := func(devs []diskIODevice) (out []string) {
		for _, d := range devs {
			out = append(out, d.name)
		}
		return out
	}
	devs := readDiskIO(writeTree(t, map[string]string{
		"proc/diskstats":                   stats("vda", "vda1", "loop0", "dm-0", "sr0", "nvme0n1", "nvme0c0n1", "cciss/c0d0"),
		"sys/block/vda/device/uevent":      "",
		"sys/block/loop0/size":             "0",
		"sys/block/dm-0/size":              "0",
		"sys/block/sr0/device/uevent":      "",
		"sys/block/nvme0n1/device/uevent":  "",
		"sys/block/nvme0c0n1/device/model": "",
		"sys/block/cciss!c0d0/device/type": "",
	}))
	if want := []string{"cciss/c0d0", "nvme0n1", "vda"}; !slices.Equal(names(devs), want) {
		t.Fatalf("with sysfs: %v, want %v", names(devs), want)
	}
	if vda := devs[2]; vda.read != 512 || vda.wrote != 1024 {
		t.Fatalf("vda: %+v, want 512 bytes per sector", vda)
	}
	devs = readDiskIO(writeTree(t, map[string]string{
		"proc/diskstats": stats("sda", "sda1", "nvme0n1", "nvme0n1p1", "mmcblk0", "mmcblk0p1", "dm-0", "loop0", "md0", "xvda"),
	}))
	if want := []string{"mmcblk0", "nvme0n1", "sda", "xvda"}; !slices.Equal(names(devs), want) {
		t.Fatalf("without sysfs: %v, want %v", names(devs), want)
	}
	for name, files := range map[string]map[string]string{
		"no file":         {"etc/hostname": "x"},
		"empty":           {"proc/diskstats": ""},
		"no whole disk":   {"proc/diskstats": stats("loop0", "dm-0")},
		"empty /sys tree": {"proc/diskstats": stats("sda"), "sys/block/loop0/size": "0"},
	} {
		if devs := readDiskIO(writeTree(t, files)); devs != nil {
			t.Errorf("%s: %+v, want nil", name, devs)
		}
	}
}

func rate(p *uint64) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprint(*p)
}

func netOf(tier netTier, ifaces ...netIface) hostSample {
	return hostSample{supported: true, net: &netSample{tier: tier, ifaces: ifaces}}
}

func TestResourceSamplerNetworkRates(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	many := func(add uint64) (out []netIface) {
		for i := range 12 {
			out = append(out, netIface{name: fmt.Sprintf("eth%02d", i), rx: 1000 + add, tx: 10 + add, up: i%2 == 0})
		}
		return out
	}
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), disks: map[string]diskStat{}, samples: []hostSample{
		netOf(netTierPhysical, netIface{"eth0", 5000, 700, true}),
		netOf(netTierPhysical, netIface{"eth0", 5000 + 10*mib, 700 + 5*mib, true}),
		// eth1 appears with a large lifetime counter: no spike.
		netOf(netTierPhysical, netIface{"eth0", 5000 + 15*mib, 700 + 5*mib, true}, netIface{"eth1", 1 << 40, 1 << 40, false}),
		netOf(netTierPhysical, netIface{"eth0", 5000 + 15*mib, 700 + 5*mib, true}, netIface{"eth1", 1<<40 + 5*mib, 1 << 40, false}),
		// eth0 is recreated and starts from zero.
		netOf(netTierPhysical, netIface{"eth0", 10, 10, true}, netIface{"eth1", 1<<40 + 10*mib, 1 << 40, false}),
		// eth1 vanishes.
		netOf(netTierPhysical, netIface{"eth0", 10 + 5*mib, 10, true}),
		{supported: true},
		netOf(netTierPhysical, many(0)...),
		netOf(netTierPhysical, many(5)...),
	}}
	rs := f.sampler()
	next := func() *resourceNetwork {
		n := rs.sample().Network
		f.advance(5*time.Second, 0)
		return n
	}
	for i, want := range []struct {
		rx, tx string
		ifaces []string // rx rate of each interface
		total  uint64
		active int
	}{
		{"nil", "nil", []string{"nil"}, 5000, 1},
		{"2097152", "1048576", []string{"2097152"}, 5000 + 10*mib, 1},
		{"1048576", "0", []string{"1048576", "nil"}, 5000 + 15*mib + 1<<40, 1},
		{"1048576", "0", []string{"0", "1048576"}, 5000 + 20*mib + 1<<40, 1},
		{"1048576", "0", []string{"nil", "1048576"}, 10 + 10*mib + 1<<40, 1},
		{"1048576", "0", []string{"1048576"}, 10 + 5*mib, 1},
	} {
		n := next()
		var per []string
		for _, it := range n.Interfaces {
			per = append(per, rate(it.RxBytesPerSec))
		}
		if rate(n.RxBytesPerSec) != want.rx || rate(n.TxBytesPerSec) != want.tx || !slices.Equal(per, want.ifaces) ||
			n.RxBytes != want.total || n.ActiveCount != want.active || n.InterfaceCount != len(want.ifaces) {
			t.Errorf("sample %d: rx %s tx %s per interface %v total %d active %d, want %+v",
				i, rate(n.RxBytesPerSec), rate(n.TxBytesPerSec), per, n.RxBytes, n.ActiveCount, want)
		}
	}
	if n := next(); n != nil {
		t.Fatalf("network without interfaces: %+v", n)
	}
	if n := next(); n.RxBytesPerSec != nil {
		t.Fatalf("a rate right after a sample without a network section: %v", *n.RxBytesPerSec)
	}
	// The list is capped, the totals are not.
	n := next()
	if len(n.Interfaces) != resourceMaxIfaces || n.InterfaceCount != 12 || n.ActiveCount != 6 || n.RxBytes != 12*1005 || rate(n.RxBytesPerSec) != "12" {
		t.Fatalf("12 interfaces: %+v rx %s", n, rate(n.RxBytesPerSec))
	}
}

func TestResourceSamplerNetworkScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tier    netTier
		runtime string
		want    string
	}{
		{netTierNamespace, "docker", "container"},
		{netTierAll, "kubernetes", "container"},
		{netTierPhysical, "docker", "host"}, // host networking
		{netTierPhysical, "", "host"},
		{netTierNamespace, "", "host"}, // an LXC guest: its whole network
	} {
		h := netOf(tc.tier, netIface{"eth0", 1, 1, true})
		h.runtime = tc.runtime
		if n, _ := networkSection(h, nil, 0); n.Scope != tc.want {
			t.Errorf("tier %d in %q: scope %q, want %q", tc.tier, tc.runtime, n.Scope, tc.want)
		}
	}
}

func TestResourceSamplerDiskIORates(t *testing.T) {
	t.Parallel()
	io := func(devs ...diskIODevice) hostSample { return hostSample{supported: true, diskIO: devs} }
	var many []diskIODevice
	for i := range 10 {
		many = append(many, diskIODevice{name: fmt.Sprintf("sd%c", 'a'+i), read: 1, wrote: 1})
	}
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), disks: map[string]diskStat{}, samples: []hostSample{
		io(diskIODevice{"vda", 1000, 2000}),
		io(diskIODevice{"vda", 2000, 12000}),
		io(diskIODevice{"vda", 2000, 12000}, diskIODevice{"vdb", 1 << 40, 1 << 40}), // hot-plugged
		io(diskIODevice{"vda", 5, 5}, diskIODevice{"vdb", 1<<40 + 500, 1 << 40}),    // vda replaced
		{supported: true},
		io(many...),
	}}
	rs := f.sampler()
	for i, want := range []struct {
		rd, wr string
		count  int
	}{{"nil", "nil", 1}, {"200", "2000", 1}, {"0", "0", 2}, {"100", "0", 2}, {}, {"nil", "nil", 10}} {
		d := rs.sample().DiskIO
		f.advance(5*time.Second, 0)
		if want.count == 0 {
			if d != nil {
				t.Errorf("sample %d: %+v, want nil", i, d)
			}
			continue
		}
		if rate(d.ReadBytesPerSec) != want.rd || rate(d.WriteBytesPerSec) != want.wr || d.DeviceCount != want.count ||
			len(d.Devices) != min(want.count, resourceMaxDevices) {
			t.Errorf("sample %d: read %s write %s devices %v of %d, want %+v",
				i, rate(d.ReadBytesPerSec), rate(d.WriteBytesPerSec), d.Devices, d.DeviceCount, want)
		}
	}
}

func TestResourceSamplerTCPRates(t *testing.T) {
	t.Parallel()
	with := func(tcp *tcpSample) hostSample {
		h := netOf(netTierPhysical, netIface{"eth0", 1, 1, true})
		h.tcp = tcp
		return h
	}
	f := &fakeResources{now: time.Unix(1_800_000_000, 0), disks: map[string]diskStat{}, samples: []hostSample{
		with(&tcpSample{established: 3, activeOpens: 100, passiveOpens: 50}),
		with(&tcpSample{established: 4, activeOpens: 107, passiveOpens: 50}),
		with(&tcpSample{established: 5, activeOpens: 1, passiveOpens: 51}), // counters reset
		with(nil),
	}}
	rs := f.sampler()
	next := func() *resourceTCP {
		tcp := rs.sample().Network.TCP
		f.advance(2*time.Second, 0)
		return tcp
	}
	if tcp := next(); tcp.Established != 3 || tcp.ActiveOpensPerSec != nil || tcp.PassiveOpensPerSec != nil {
		t.Fatalf("first: %+v", tcp)
	}
	if tcp := next(); tcp.Established != 4 || *tcp.ActiveOpensPerSec != 3.5 || *tcp.PassiveOpensPerSec != 0 {
		t.Fatalf("7 opens in 2 s: %+v", tcp)
	}
	if tcp := next(); tcp.Established != 5 || tcp.ActiveOpensPerSec != nil || tcp.PassiveOpensPerSec != nil {
		t.Fatalf("after a reset: %+v", tcp)
	}
	if tcp := next(); tcp != nil {
		t.Fatalf("without /proc/net/snmp: %+v", tcp)
	}
}
