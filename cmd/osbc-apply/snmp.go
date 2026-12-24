// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// snmpPasswords reads the passwords of the users of the SNMPv3 agent, by the path the configuration names. One that cannot be read is said on the log and left out:
// the configuration is taken without that user, and the alarm snmp.users.missing names them.
func snmpPasswords(root string, c config.Config, log io.Writer) map[string]string {
	if c.SNMP == nil {
		return nil
	}
	out := map[string]string{}
	for _, u := range c.SNMP.Users {
		for _, f := range []string{u.AuthPasswordFile, u.PrivPasswordFile} {
			b, err := readPasswordFile(filepath.Join(root, f))
			if err != nil {
				_, _ = fmt.Fprintf(log, "osbc-apply: a password of the SNMP user %s cannot be read: %v\n", u.Name, err)
				continue
			}
			out[f] = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		}
	}
	return out
}
