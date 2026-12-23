// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

// SNMPConfigFile is the generated name of the configuration of the SNMPv3 agent. It holds the passwords of its users: only the agent's group reads it.
const SNMPConfigFile = "osbc-snmp.json"

// snmpAgentConfig is the file the agent reads. A user whose passwords this host does not have (or cannot use) is named and left out: a node of a pair takes the
// configuration of the other also before its own files have been put on it, and the alarm snmp.users.missing says what is to be done.
func snmpAgentConfig(c config.Config, rt Runtime) (string, error) {
	s := c.SNMP
	own, shared := c.SNMPAddresses()
	out := snmpagent.Config{Listen: own, Shared: shared, Port: s.PortOrDefault(), Users: []snmpagent.User{}, Contact: s.Contact, Location: s.Location}
	for _, p := range s.Sources() {
		out.Sources = append(out.Sources, p.String())
	}
	for _, u := range s.Users {
		x := snmpagent.User{Name: u.Name, Auth: u.AuthOrDefault(), AuthPassword: rt.SNMPPasswords[u.AuthPasswordFile], PrivPassword: rt.SNMPPasswords[u.PrivPasswordFile]}
		if x.Check() != nil {
			out.Missing = append(out.Missing, u.Name)
			continue
		}
		out.Users = append(out.Users, x)
	}
	return out.Marshal()
}
