// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Host is what the agent reads of the host itself. Nil and zero parts were not read.
type Host struct {
	Uptime  time.Duration
	Synced  *bool
	CPU     *CPUTime
	Memory  *Memory
	Disks   []Disk
	Links   []Link
	LinksOK bool
}

// CPUTime is the time of all processors since the start, in the units of /proc/stat.
type CPUTime struct{ Busy, Total uint64 }

// Memory is in kilobytes.
type Memory struct{ Total, Used uint64 }

// Disk is a file system, in megabytes; Percent is of what the SBC can use.
type Disk struct {
	Number     int
	Name       string
	Size, Used uint64
	Percent    int
}

// Link is a network interface.
type Link struct {
	Index, Type, MTU    int
	Name, Alias         string
	Speed               int // megabits a second, 0 when not known
	Address             []byte
	Up, Promiscuous     bool
	Oper                string
	Physical            bool
	In, Out             uint64 // octets
	InPkts, OutPkts     uint64
	InMulticast         uint64
	InDrops, OutDrops   uint64
	InErrors, OutErrors uint64
}

// disks are the file systems that are shown, with their numbers in the MIB.
var disks = []struct {
	number     int
	name, path string
}{{1, "system", "/"}, {2, "state", "/var/lib"}, {3, "log", "/var/log"}}

const maxLinks = 256

// ReadHost reads the host below root ("/" but in the tests).
func ReadHost(root string) Host {
	var h Host
	if f := strings.Fields(small(filepath.Join(root, "proc/uptime"))); len(f) > 0 {
		if s, err := strconv.ParseFloat(f[0], 64); err == nil && s > 0 && s < 1e10 {
			h.Uptime = time.Duration(s * float64(time.Second))
		}
	}
	h.CPU = parseCPU(small(filepath.Join(root, "proc/stat")))
	h.Memory = parseMemory(small(filepath.Join(root, "proc/meminfo")))
	h.Links, h.LinksOK = readLinks(filepath.Join(root, "sys/class/net"))
	for _, d := range disks {
		if blocks, free, avail, size, ok := statfs(filepath.Join(root, d.path)); ok && blocks > 0 && free <= blocks {
			used := blocks - free
			x := Disk{Number: d.number, Name: d.name, Size: megabytes(blocks, size), Used: megabytes(used, size)}
			if used+avail > 0 {
				x.Percent = int(min((used*100+used+avail-1)/(used+avail), 100)) //nolint:gosec // at most 100: rounded up, as df does
			}
			h.Disks = append(h.Disks, x)
		}
	}
	return h
}

func megabytes(blocks, size uint64) uint64 {
	const mb = 1 << 20
	return blocks/mb*size + blocks%mb*size/mb
}

func small(path string) string {
	f, err := os.Open(path) //nolint:gosec // files of the kernel
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return ""
	}
	return string(b)
}

// parseCPU reads the first line of /proc/stat: user, nice, system, idle, iowait, irq, softirq, steal (what follows is in user already).
func parseCPU(s string) *CPUTime {
	line, _, _ := strings.Cut(s, "\n")
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return nil
	}
	var c CPUTime
	for i, x := range f[1:9] {
		n, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return nil
		}
		c.Total += n
		if i != 3 && i != 4 {
			c.Busy += n
		}
	}
	return &c
}

func parseMemory(s string) *Memory {
	var total, avail uint64
	found := 0
	for _, line := range strings.Split(s, "\n") {
		k, v, _ := strings.Cut(line, ":")
		if k != "MemTotal" && k != "MemAvailable" {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
		if err != nil {
			return nil
		}
		if found++; k == "MemTotal" {
			total = n
		} else {
			avail = n
		}
	}
	if found != 2 || total == 0 || avail > total {
		return nil
	}
	return &Memory{Total: total, Used: total - avail}
}

func readLinks(dir string) ([]Link, bool) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	var out []Link
	for _, e := range ents {
		at := func(p string) string { return strings.TrimSpace(small(filepath.Join(dir, e.Name(), p))) }
		num := func(p string) uint64 { n, _ := strconv.ParseUint(at(p), 10, 64); return n }
		small := func(p string) int { return int(min(num(p), 1<<31-1)) } //nolint:gosec // bounded
		l := Link{Name: e.Name(), Index: small("ifindex")}
		if l.Index == 0 || len(out) == maxLinks { // not a link (bonding_masters), or gone meanwhile
			continue
		}
		flags, _ := strconv.ParseUint(strings.TrimPrefix(at("flags"), "0x"), 16, 32)
		l.Up, l.Promiscuous = flags&0x1 != 0, flags&0x100 != 0
		l.Type, l.MTU, l.Speed = small("type"), small("mtu"), small("speed") // the speed is -1, or cannot be read, where there is none
		l.Alias, l.Oper = at("ifalias"), at("operstate")
		l.Address, _ = hex.DecodeString(strings.ReplaceAll(at("address"), ":", ""))
		_, err := os.Stat(filepath.Join(dir, e.Name(), "device"))
		l.Physical = err == nil
		l.In, l.Out = num("statistics/rx_bytes"), num("statistics/tx_bytes")
		l.InPkts, l.OutPkts, l.InMulticast = num("statistics/rx_packets"), num("statistics/tx_packets"), num("statistics/multicast")
		l.InDrops, l.OutDrops = num("statistics/rx_dropped"), num("statistics/tx_dropped")
		l.InErrors, l.OutErrors = num("statistics/rx_errors"), num("statistics/tx_errors")
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, true
}
