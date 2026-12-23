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
var LsblkArgs = []string{"lsblk", "--json", "--bytes", "--output", "PATH,TYPE,SIZE,MODEL,RO,RM,FSTYPE,LABEL,MOUNTPOINTS"}

type blockDevice struct {
	Path     string        `json:"path"`
	Type     string        `json:"type"`
	Size     uint64        `json:"size"`
	Model    string        `json:"model"`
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
		}
		out = append(out, Disk{Path: d.Path, Model: strings.TrimSpace(d.Model), Size: d.Size, Holds: strings.Join(on, ", ")})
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
		out = append(out, NIC{Name: n, MAC: strings.ToLower(read(n, "address")), Up: read(n, "carrier") == "1"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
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
