// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// keepPlan is what osbc-keepcalls has to make for this script before it starts (docs/KEEP-CALLS.md).
func keepPlan(c config.Config, topology, record, i3, pair bool) keepcalls.Plan {
	p := keepcalls.Plan{Licensed: licenseProfile, Topology: topology, Record: record, I3: i3, Pair: pair, Memory: c.Security.Limits.SharedMemory()}
	pre := preemptNumbers(c)
	for i, t := range cappedTrunks(c) {
		p.Trunks = append(p.Trunks, keepcalls.Trunk{Name: t.Name, Number: i + 1, Profile: capProfile(c, t), Preempt: slices.Contains(pre, i+1)})
	}
	for _, t := range tlsTrunks(c) {
		p.TLSCallers = append(p.TLSCallers, tlsCallerAddrs(t)...)
	}
	if c.CDR.On() {
		p.Rows = append(p.Rows, cdrKept...)
	}
	if LocalRelay(c) {
		p.Relay = strings.TrimPrefix(c.RTPEngine.Socket, "udp:") // the same address on TCP (rtpengineConf)
	}
	return p
}

// keepTable is the parameters that load one of the tables of the kept calls. The htable module has one database for all its tables, the folder of the routes, so
// the table is named by its path from there.
func keepTable(name string) string {
	rel, err := filepath.Rel(RoutesDBDir, keepcalls.StateDir)
	if err != nil {
		panic(err) // two absolute constants
	}
	return fmt.Sprintf("dbmode=0;dbtable=%s/%s;", rel, name)
}
