// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/mib/smi"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

// What is sent is what the module says, and everything in the module is sent.
func TestTheNotificationsAreThoseOfTheMIB(t *testing.T) {
	for _, ent := range []string{DefaultEnterprise, "1.3.6.1.4.1.9999.5"} {
		text, err := mib.Text(mib.Alarm, ent)
		if err != nil {
			t.Fatal(err)
		}
		defs, err := smi.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		objects, notes, grouped := map[string]smi.Object{}, map[string]smi.Object{}, map[string]bool{}
		for _, d := range defs {
			switch d.Kind {
			case "OBJECT-TYPE":
				objects[d.OID] = d
				if d.Access != "accessible-for-notify" {
					t.Errorf("%s has the access %s", d.Name, d.Access)
				}
			case "NOTIFICATION-TYPE":
				notes[d.OID] = d
			case "OBJECT-GROUP", "NOTIFICATION-GROUP":
				for _, m := range d.Members {
					grouped[m] = true
				}
			}
		}
		s := &SNMP{ent: ent}
		for kind := range trapNumber {
			oid, binds, err := s.notification(Event{Kind: kind})
			if err != nil {
				t.Fatal(err)
			}
			n, ok := notes[oid]
			if !ok || !grouped[n.Name] {
				t.Errorf("%s: %s is not in the module and its group", kind, oid)
			}
			delete(notes, oid)
			var names []string
			for _, b := range binds {
				o, ok := objects[b.OID]
				if !ok || smi.Tag(o.Syntax) != snmpv3.Tag(b.Value) || !grouped[o.Name] {
					t.Errorf("%s: %s is sent with the type %#x, the module says %+v", kind, b.OID, snmpv3.Tag(b.Value), o)
				}
				names = append(names, o.Name)
			}
			if strings.Join(names, " ") != strings.Join(n.Members, " ") || len(names) != len(objects) {
				t.Errorf("%s sends %v, the module says %v", kind, names, n.Members)
			}
		}
		if len(notes) != 0 {
			t.Errorf("never sent: %v", notes)
		}
	}
}
