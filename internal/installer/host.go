// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// LsblkArgs is how lsblk is asked for the disks.
var LsblkArgs = []string{"lsblk", "--json", "--bytes", "--output", "PATH,TYPE,SIZE,MODEL,SERIAL,WWN,TRAN,HCTL,RO,FSTYPE,LABEL,MOUNTPOINTS"}

type blockDevice struct {
	Path     string        `json:"path"`
	Type     string        `json:"type"`
	Size     uint64        `json:"size"`
	Model    string        `json:"model"`
	Serial   string        `json:"serial"`
	WWN      string        `json:"wwn"`
	Tran     string        `json:"tran"`
	HCTL     string        `json:"hctl"`
	RO       bool          `json:"ro"`
	FSType   string        `json:"fstype"`
	Label    string        `json:"label"`
	Mounts   []string      `json:"mountpoints"`
	Children []blockDevice `json:"children"`
}

var devRe = regexp.MustCompile(`^/dev/[a-z0-9]+$`)

// inUse says that the device or something on it is mounted: the medium the installer runs from is.
func (b blockDevice) inUse() bool {
	for _, m := range b.Mounts {
		if m != "" {
			return true
		}
	}
	for _, c := range b.Children {
		if c.inUse() {
			return true
		}
	}
	return false
}

// parseDisks reads the answer of lsblk: whole disks that can be written and that nothing uses.
func parseDisks(b []byte) ([]Disk, error) {
	var a struct {
		Devices []blockDevice `json:"blockdevices"`
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("the list of the disks cannot be read: %w", err)
	}
	var out []Disk
	for _, d := range a.Devices {
		if d.Type != "disk" || d.RO || d.Size == 0 || !devRe.MatchString(d.Path) || d.inUse() {
			continue
		}
		disk := Disk{Path: d.Path, Model: strings.TrimSpace(d.Model), Size: d.Size, Serial: strings.TrimSpace(d.Serial), WWN: strings.TrimSpace(d.WWN), Tran: d.Tran, HCTL: d.HCTL}
		if !strings.ContainsAny(strings.TrimPrefix(strings.TrimPrefix(disk.WWN, "0x"), "eui."), "123456789abcdefABCDEF") {
			disk.WWN = "" // all zeros: the maker left it out
		}
		var on []string
		if n := len(d.Children); n == 1 {
			on = append(on, "1 partition")
		} else if n > 1 {
			on = append(on, fmt.Sprintf("%d partitions", n))
		}
		for _, p := range append([]blockDevice{d}, d.Children...) {
			if s := strings.TrimSpace(p.FSType + " " + p.Label); s != "" {
				on = append(on, s)
			}
			switch {
			case p.FSType == "mpath_member":
				disk.Refused = "it is one path to a multipath disk"
			case strings.HasSuffix(p.FSType, "_member"): // linux_raid_member, LVM2_member, isw_raid_member, ...
				disk.Array = true
			}
		}
		for _, c := range d.Children {
			if c.Type != "part" || len(c.Children) != 0 {
				disk.Refused = "an array or a volume on it is running"
			}
		}
		disk.Holds = strings.Join(on, ", ")
		out = append(out, disk)
	}
	for i := range out {
		for j := range out {
			if i != j && out[i].WWN != "" && out[i].WWN == out[j].WWN && (out[i].Serial == "" || out[j].Serial == "" || out[i].Serial == out[j].Serial) {
				out[i].Refused = "it is the same disk as " + out[j].Path + ", on another path"
			}
		}
	}
	return out, nil
}

// findNICs lists the Ethernet ports of the machine (root is /sys/class/net): devices with hardware behind them, not the ones the system made.
func findNICs(root string) ([]NIC, error) {
	es, err := os.ReadDir(root)
	if err != nil {
		return nil, errors.New("the network ports cannot be read")
	}
	read := func(n, f string) string {
		b, _ := os.ReadFile(filepath.Join(root, n, f)) //nolint:gosec // below /sys; the carrier of a port that is down gives an error
		return strings.TrimSpace(string(b))
	}
	var out []NIC
	for _, e := range es {
		n := e.Name()
		if _, err := os.Stat(filepath.Join(root, n, "device")); err != nil || read(n, "type") != "1" {
			continue
		}
		c := read(n, "carrier")
		out = append(out, NIC{Name: n, MAC: strings.ToLower(read(n, "address")), Up: c == "1", Unknown: c == ""})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// PortsUp switches the ports on, without an address, so that they say whether they have a link, and gives them a few seconds to find it.
func PortsUp(sysNet, ipv6Conf string, up func(name string) error, wait func()) {
	ns, err := findNICs(sysNet)
	if err != nil {
		return
	}
	for _, n := range ns {
		_ = os.WriteFile(filepath.Join(ipv6Conf, n.Name, "disable_ipv6"), []byte("1"), 0o644) //nolint:gosec // a setting of the live system's kernel
		_ = up(n.Name)                                                                        // a port that stays down is shown as unknown
	}
	for range 8 {
		wait()
		ns, _ = findNICs(sysNet)
		all := true
		for _, n := range ns {
			all = all && n.Up
		}
		if all {
			return
		}
	}
}

// SameDisk finds the disk that was chosen again, just before it is erased: the kernel gives a name to another disk when one is unplugged or resets.
func SameDisk(disks []byte, d Disk) error {
	ds, err := parseDisks(disks)
	if err != nil {
		return err
	}
	for _, n := range ds {
		if n == d {
			return nil
		}
	}
	return fmt.Errorf("%s is not the disk any more that you chose, or it is in use now: this try erased nothing", d.Path)
}

// StillDisk says that the name still belongs to the disk that was chosen, whatever was written to it since.
func StillDisk(disks []byte, d Disk) error {
	ds, err := parseDisks(disks)
	if err != nil {
		return err
	}
	for _, n := range ds {
		if n.Path == d.Path && n.Size == d.Size && n.Model == d.Model && n.Serial == d.Serial && n.WWN == d.WWN && n.HCTL == d.HCTL {
			return nil
		}
	}
	return fmt.Errorf("%s is another disk now, or it is in use", d.Path)
}

// FindHost says what the machine has. disks is what lsblk answered.
func FindHost(disks []byte, sysNet string) (Host, error) {
	ds, err := parseDisks(disks)
	if err != nil {
		return Host{}, err
	}
	ns, err := findNICs(sysNet)
	return Host{Disks: ds, NICs: ns}, err
}
