// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const lsblk = `{"blockdevices":[
 {"path":"/dev/loop0","type":"loop","size":900000000,"model":null,"ro":true,"rm":false,"fstype":"squashfs","label":null,"mountpoints":["/run/osbc/image"]},
 {"path":"/dev/sr0","type":"rom","size":1700000000,"model":"QEMU DVD-ROM","ro":true,"rm":true,"fstype":"iso9660","label":"OSBC","mountpoints":["/run/osbc/medium"]},
 {"path":"/dev/sda","type":"disk","size":68719476736,"model":"VIRTUAL-DISK  ","ro":false,"rm":false,"fstype":null,"label":null,"mountpoints":[null]},
 {"path":"/dev/sdb","type":"disk","size":68719476736,"model":"OLD","ro":false,"rm":false,"fstype":null,"label":null,"mountpoints":[null],
  "children":[{"path":"/dev/sdb1","type":"part","size":1048576,"fstype":null,"label":null,"mountpoints":[null]},{"path":"/dev/sdb2","type":"part","size":68000000000,"fstype":"xfs","label":"osbc-root","mountpoints":[null]}]},
 {"path":"/dev/sdc","type":"disk","size":32000000000,"model":"USB STICK","ro":false,"rm":true,"fstype":"iso9660","label":"OSBC","mountpoints":[null],
  "children":[{"path":"/dev/sdc1","type":"part","size":1700000000,"fstype":"iso9660","label":"OSBC","mountpoints":["/run/osbc/medium"]}]},
 {"path":"/dev/sdd","type":"disk","size":68719476736,"model":"LOCKED","ro":true,"rm":false,"fstype":null,"label":null,"mountpoints":[null]},
 {"path":"/dev/nvme0n1","type":"disk","size":512110190592,"model":"NVME","ro":false,"rm":false,"fstype":null,"label":null,"mountpoints":[null]}
]}`

// The medium the installer runs from is never offered: neither as a disc nor as a stick.
func TestOnlyDisksThatCanBeErasedAreOffered(t *testing.T) {
	ds, err := parseDisks([]byte(lsblk))
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 3 || ds[0].Path != "/dev/sda" || ds[1].Path != "/dev/sdb" || ds[2].Path != "/dev/nvme0n1" {
		t.Fatalf("%+v", ds)
	}
	if ds[0].Holds != "" || ds[0].Model != "VIRTUAL-DISK" || ds[0].Size != 64<<30 {
		t.Errorf("%+v", ds[0])
	}
	if ds[1].Holds != "2 partitions, xfs osbc-root" {
		t.Errorf("%q", ds[1].Holds)
	}
	for _, bad := range []string{"", "{}", `{"blockdevices":[{"path":"sda","type":"disk","size":1}]}`} {
		if ds, err := parseDisks([]byte(bad)); err == nil && len(ds) != 0 {
			t.Errorf("%q: %+v", bad, ds)
		}
	}
}

func TestOnlyRealNetworkPortsAreOffered(t *testing.T) {
	d := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		f := filepath.Join(d, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for n, mac := range map[string]string{"eno2": "AC:1F:6B:00:00:02", "eno1": "ac:1f:6b:00:00:01", "lo": "00:00:00:00:00:00", "docker0": "02:42:00:00:00:01", "ib0": "80:00:02:08:fe:80:00:00"} {
		put(n+"/address", mac)
		put(n+"/type", map[bool]string{true: "1", false: "32"}[n != "ib0"])
		put(n+"/carrier", map[bool]string{true: "1", false: "0"}[n == "eno1"])
		if n != "lo" && n != "docker0" {
			put(n+"/device/uevent", "")
		}
	}
	ns, err := findNICs(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 2 || ns[0] != (NIC{Name: "eno1", MAC: "ac:1f:6b:00:00:01", Up: true}) || ns[1] != (NIC{Name: "eno2", MAC: "ac:1f:6b:00:00:02"}) {
		t.Errorf("%+v", ns)
	}
}

func TestDisksOfArraysAndPathsAreTold(t *testing.T) {
	ds, err := parseDisks([]byte(`{"blockdevices":[
 {"path":"/dev/sda","type":"disk","size":68719476736,"model":"MR9460","serial":"0001","wwn":"0x1","tran":"sas","fstype":null,"mountpoints":[null]},
 {"path":"/dev/sdb","type":"disk","size":68719476736,"model":"MR9460","serial":"0002","wwn":"0x2","tran":"sas","fstype":"linux_raid_member","mountpoints":[null]},
 {"path":"/dev/sdc","type":"disk","size":68719476736,"model":"SAN","wwn":"0x3","tran":"fc","mountpoints":[null]},
 {"path":"/dev/sdd","type":"disk","size":68719476736,"model":"SAN","wwn":"0x3","tran":"fc","mountpoints":[null]},
 {"path":"/dev/sde","type":"disk","size":68719476736,"fstype":"mpath_member","mountpoints":[null]},
 {"path":"/dev/sdf","type":"disk","size":68719476736,"mountpoints":[null],"children":[{"path":"/dev/md0","type":"raid1","size":1,"mountpoints":[null]}]}]}`))
	if err != nil || len(ds) != 6 {
		t.Fatal(ds, err)
	}
	if describe(ds[0]) == strings.ReplaceAll(describe(ds[1]), "sdb", "sda") || !strings.Contains(describe(ds[0]), "serial 0001") {
		t.Error("two disks of the same kind cannot be told apart: " + describe(ds[0]))
	}
	for i, want := range []bool{true, true, false, false, false, false} {
		if ds[i].usable() != want {
			t.Errorf("%+v", ds[i])
		}
	}
	if ds[0].Array || !ds[1].Array {
		t.Error("the member of an array is not told")
	}
}

// A port that is down does not say whether it has a link: the ports are switched on first.
func TestThePortsAreSwitchedOnToReadTheirLink(t *testing.T) {
	d := t.TempDir()
	for _, f := range []string{"eno1/address", "eno1/type", "eno1/device/uevent"} {
		p := filepath.Join(d, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if ns, _ := findNICs(d); !ns[0].Unknown || ns[0].Up {
		t.Errorf("%+v", ns)
	}
	waits := 0
	PortsUp(d, d, func(n string) error { return os.WriteFile(filepath.Join(d, n, "carrier"), []byte("0\n"), 0o600) }, func() {
		if waits++; waits == 3 { // the link takes its time
			_ = os.WriteFile(filepath.Join(d, "eno1/carrier"), []byte("1\n"), 0o600)
		}
	})
	if ns, _ := findNICs(d); !ns[0].Up || ns[0].Unknown || waits != 3 {
		t.Errorf("%+v after %d", ns, waits)
	}
}

// Some makers leave the world wide name at zero, or give every disk the same: the serial numbers then tell the disks apart.
func TestAWorthlessWWNDoesNotRefuseADisk(t *testing.T) {
	ds, err := parseDisks([]byte(`{"blockdevices":[
 {"path":"/dev/nvme0n1","type":"disk","size":68719476736,"serial":"A","wwn":"eui.0000000000000000","mountpoints":[null]},
 {"path":"/dev/nvme1n1","type":"disk","size":68719476736,"wwn":"eui.0000000000000000","mountpoints":[null]},
 {"path":"/dev/sda","type":"disk","size":68719476736,"serial":"C","wwn":"0x5000","mountpoints":[null]},
 {"path":"/dev/sdb","type":"disk","size":68719476736,"serial":"D","wwn":"0x5000","mountpoints":[null]}]}`))
	if err != nil || len(ds) != 4 {
		t.Fatal(ds, err)
	}
	for _, d := range ds {
		if !d.usable() {
			t.Errorf("%+v", d)
		}
	}
	if !strings.Contains(describe(ds[1]), "no serial number") {
		t.Error(describe(ds[1]))
	}
}
