// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

// snmpStatus gives the status of the SNMPv3 agent, and whether the running configuration has one.
func snmpStatus(cs *cfgstore.Store, path string) func() (snmpagent.Status, bool, error) {
	return func() (snmpagent.Status, bool, error) {
		if c, ok := cs.Running(); !ok || c.SNMP == nil {
			return snmpagent.Status{}, false, nil
		}
		st, err := snmpagent.ReadStatus(path, time.Now())
		return st, true, err
	}
}

// snmpRevision tells one running configuration from another: the newest version of the history is the one that runs.
func snmpRevision(cs *cfgstore.Store) func() string {
	return func() string {
		if v := cs.Versions(); len(v) > 0 {
			return fmt.Sprintf("%d %s", v[0].N, v[0].Digest)
		}
		return ""
	}
}

// snmpTrunksOf gives the trunks of the running configuration, with the addresses the signalling service checks.
func snmpTrunksOf(running func() (config.Config, bool)) func() []api.SNMPTrunk {
	return func() []api.SNMPTrunk {
		c, ok := running()
		if !ok {
			return nil
		}
		out := make([]api.SNMPTrunk, 0, len(c.Trunks))
		sets := render.FailoverSets(c)
		for _, t := range c.Trunks {
			x := api.SNMPTrunk{Name: t.Name, TLS: t.Transport == "tls", Capped: t.MaxCalls > 0, Host: render.HostKey(t.Host)}
			for _, a := range t.CheckedAddresses() {
				x.Addresses = append(x.Addresses, sigstatus.AddressKey(sets[t.Name], a))
			}
			out = append(out, x)
		}
		return out
	}
}

// namedTrunks gives the host name of each trunk of the running configuration that has one, as the resolver's table writes it.
func namedTrunks(running func() (config.Config, bool)) func() map[string]string {
	return func() map[string]string {
		c, _ := running()
		out := map[string]string{}
		for _, t := range c.Trunks {
			if h := render.HostKey(t.Host); h != "" {
				out[t.Name] = h
			}
		}
		return out
	}
}

// publishSNMP writes the state for the SNMPv3 agent at a fixed pace while the configuration has the agent, and takes the file away when it has none. A failure that
// goes on is said once: the agent says that the state is not known, and the alarms go on without it.
func publishSNMP(ctx context.Context, path string, every time.Duration, running func() (config.Config, bool), publish func(string) error, fail func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	said := false
	for {
		if c, ok := running(); ok && c.SNMP != nil {
			err := publish(path)
			if err != nil && !said {
				fail(err)
			}
			said = err != nil
		} else {
			_ = os.Remove(path)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
