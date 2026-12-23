// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"os"
	"path/filepath"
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
	if len(ns) != 2 || ns[0] != (NIC{"eno1", "ac:1f:6b:00:00:01", true}) || ns[1] != (NIC{"eno2", "ac:1f:6b:00:00:02", false}) {
		t.Errorf("%+v", ns)
	}
}
