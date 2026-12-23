// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func snmpCfg() config.Config {
	c := cfg(5060)
	c.Interfaces = []config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{c.Listen.Address + "/24"}, Gateway: "192.0.2.1", DefaultRoute: true}}
	c.RTPEngine.MediaAddresses = []string{c.Listen.Address}
	c.SNMP = &config.SNMP{AllowedSources: []string{"10.0.0.9"}, Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "p.secret"}}}
	return c
}

// The agent is set up alone and last: a change of it restarts nothing of the calls, and one that will not start does not undo the configuration.
func TestTheSNMPAgentIsSetUpAloneAndNeverUndoesAConfiguration(t *testing.T) {
	root := t.TempDir()
	ran := &[]string{}
	file := filepath.Join(root, "etc/osbc-snmp/osbc.json")
	a := &SystemApplier{Root: root,
		Runtime: func(config.Config) render.Runtime {
			return render.Runtime{SNMPPasswords: map[string]string{config.SNMPKeyDir + "a.secret": "auth password", config.SNMPKeyDir + "p.secret": "priv password"}}
		},
		Check:        func(context.Context) error { return nil },
		Restart:      func(context.Context) error { *ran = append(*ran, "kamailio"); return nil },
		FirewallLoad: func(context.Context) error { *ran = append(*ran, "firewall"); return nil }, FirewallUnload: func(context.Context) error { return nil },
		SNMPSetup: func(context.Context) error {
			if _, err := os.Stat(file); err == nil {
				*ran = append(*ran, "snmp")
			} else {
				*ran = append(*ran, "snmp gone")
			}
			return errors.New("will not start")
		}}
	if err := a.Apply(snmpCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "firewall", "kamailio", "snmp")
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	c := snmpCfg()
	c.SNMP.Location = "Rack 4"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "firewall", "snmp")
	c.SNMP = nil
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "firewall", "snmp gone")
}
