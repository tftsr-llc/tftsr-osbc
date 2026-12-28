// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// keepPlan is what osbc-keepcalls has to make for this script before it starts (docs/KEEP-CALLS.md).
func keepPlan(c config.Config, d mainData) keepcalls.Plan {
	p := keepcalls.Plan{Licensed: licenseProfile, Topology: d.Topology, Record: d.Record, I3: d.I3ElementID != "", Pair: d.DMQ, Memory: c.Security.Limits.SharedMemory(),
		MaxCall: d.MaxCall, Refer: d.Refer}
	unused := unusedCallVars(d)
	for _, v := range callVars {
		if unused[v] {
			v = ""
		}
		p.CallState = append(p.CallState, v)
	}
	for i, t := range cappedTrunks(c) {
		p.Trunks = append(p.Trunks, keepcalls.Trunk{Name: t.Name, Number: i + 1, Profile: capProfile(c, t)})
	}
	for _, t := range tlsTrunks(c) {
		p.TLSCallers = append(p.TLSCallers, tlsCallerAddrs(t)...)
	}
	if c.CDR.On() {
		p.Rows = append(p.Rows, cdrKept...)
	}
	if d.Record {
		p.Rows = append(p.Rows, codecsKept...)
	}
	if LocalRelay(c) {
		p.Relay = strings.TrimPrefix(c.RTPEngine.Socket, "udp:") // the same address on TCP (rtpengineConf)
	}
	return p
}

// codecsKept are the rows of recc, the codecs each side of a recorded call declared (route[REC_SET]).
var codecsKept = []keepcalls.VarRow{{Table: "recc", After: "|c", Var: "rcc"}, {Table: "recc", After: "|t", Var: "rct"}}

// keepTable is the parameters that load one of the tables of the kept calls. The htable module has one database for all its tables, the folder of the routes, so
// the table is named by its path from there.
func keepTable(name string) string {
	rel, err := filepath.Rel(RoutesDBDir, keepcalls.StateDir)
	if err != nil {
		panic(err) // two absolute constants
	}
	return fmt.Sprintf("dbmode=0;dbtable=%s/%s;", rel, name)
}
