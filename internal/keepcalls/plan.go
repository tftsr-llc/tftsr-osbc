// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"crypto/md5" //nolint:gosec // the script files a call under the MD5 of its Call-ID; nothing is protected by it
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	// StateDir holds the calls: in memory (a tmpfs), of the signalling service's own user, mode 0700.
	StateDir = "/run/osbc-calls"
	// planMark begins the line of kamailio.cfg that says what Restore has to make.
	planMark = "# osbc-keepcalls: "
)

// The tables Kamailio reads when it starts, by the names of the files in StateDir.
const (
	fileVersion = "version"
	fileDialogs = "dialog"
	fileVars    = "dialog_vars"
	// SlotTable is the call slots, TopoTable the contacts of topology hiding, RecordTable the calls marked for recording, I3Table the identifiers for i3 logging,
	// PreemptTable the details of the calls that may be preempted.
	SlotTable    = "calls"
	TopoTable    = "topo"
	RecordTable  = "recq"
	I3Table      = "i3call"
	PreemptTable = "pvd"
)

// PreemptList is the table of the calls of the capped trunk with this number that may be preempted.
func PreemptList(n int) string { return fmt.Sprintf("pv_%d", n) }

// Trunk is a trunk whose calls are counted.
type Trunk struct {
	Name    string `json:"name"`
	Number  int    `json:"number"`  // its place among the capped trunks
	Profile string `json:"profile"` // the dialog profile its calls are counted in
	Preempt bool   `json:"preempt,omitempty"`
}

// VarRow is a row that each call has in a table and that holds no more than one of its variables: a node that ended has the variable with the call, not the table. The key
// is the key of the call (its variable ckey) between Before and After. A call without the variable has no row.
type VarRow struct {
	Table  string `json:"table"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Var    string `json:"var"`
}

// Plan is what the configuration that starts wants of the calls that are brought back. The renderer writes it into kamailio.cfg, so that it is always the plan of
// the script that starts.
type Plan struct {
	Licensed string  `json:"licensed"` // the profile every call is counted in
	Trunks   []Trunk `json:"trunks,omitempty"`
	Topology bool    `json:"topology,omitempty"`
	Record   bool    `json:"record,omitempty"`
	I3       bool    `json:"i3,omitempty"`
	Pair     bool    `json:"pair,omitempty"`
	// Rows are the tables that are made of variables alone.
	Rows []VarRow `json:"rows,omitempty"`
	// TLSCallers are the addresses of the trunks the SBC can open a TLS connection to: a call from one of them is reached at its Contact when its own connection is gone.
	TLSCallers []string `json:"tls_callers,omitempty"`
	// Memory is the size of the shared memory the service starts with, in megabytes.
	Memory int `json:"memory,omitempty"`
	// Relay is the control address of the media relay on this host; empty when the relay is on another one.
	Relay string `json:"relay,omitempty"`
}

// Tables names the tables the script of this plan reads from StateDir.
func (p Plan) Tables() []string {
	out := []string{SlotTable}
	if p.Topology {
		out = append(out, TopoTable)
	}
	if p.Record {
		out = append(out, RecordTable)
	}
	if p.I3 {
		out = append(out, I3Table)
	}
	some := false
	for _, t := range p.Trunks {
		if t.Preempt {
			out, some = append(out, PreemptList(t.Number)), true
		}
	}
	if some {
		out = append(out, PreemptTable)
	}
	for _, r := range p.Rows {
		if !slices.Contains(out, r.Table) {
			out = append(out, r.Table)
		}
	}
	return out
}

// Line is the plan as a line of the script.
func (p Plan) Line() string {
	b, err := json.Marshal(p)
	if err != nil {
		panic(err) // strings, numbers and booleans
	}
	return planMark + string(b)
}

// ReadPlan finds the plan in the script.
func ReadPlan(script string) (Plan, error) {
	var p Plan
	for l := range strings.Lines(script) {
		if j, ok := strings.CutPrefix(l, planMark); ok {
			if err := json.Unmarshal([]byte(j), &p); err != nil {
				return p, fmt.Errorf("the plan in the script: %w", err)
			}
			return p, nil
		}
	}
	return p, errors.New("the script has no plan for the calls")
}

// unreadKey is a variable of no call. The module writes its tables when it ends only if it has changed them, and it changes an empty one never: a start on
// empty tables that ends without a call would look like one that was killed. With this row it empties the table when it starts, and so writes it when it ends: a
// table that still has the row was not written.
const unreadKey = "osbc_unread"

// unusedEntry is an entry of the table of dialogs with no call in it, where the module drops a variable without a word (with calls in all of them it logs a warning).
func unusedEntry(calls []*Call) int {
	used := make([]bool, hashSize)
	for _, c := range calls {
		if c.Entry >= 0 && c.Entry < hashSize {
			used[c.Entry] = true
		}
	}
	return max(slices.Index(used, false), 0)
}

// unread says that the table of the variables is one this package wrote and the service has not written since.
func unread(vars []byte) bool {
	t, err := parseTable(vars)
	return err == nil && len(t.rows) > 0 && slices.Contains(t.rows[len(t.rows)-1], unreadKey)
}

const (
	// What a call takes of the shared memory while the service starts, when its rows are in it three times (the table, the answer to the query, the dialog):
	// measured with 3400 to 6000 calls, 30 KB for the plainest and 73 KB for one with everything (docs/KEEP-CALLS.md).
	dialogMemory   = 8000
	variableMemory = 1400
	textMemory     = 5 // for a byte of the names and values
	// maxRows is the number of variables the private memory of the main process (192 MB) was seen to take.
	maxRows = 370000
	// defaultMemory is that of the configuration (security.limits.shared_memory_mb).
	defaultMemory = 256
)

func (p Plan) memory() int {
	if p.Memory > 0 {
		return p.Memory
	}
	return defaultMemory
}

// fit leaves out the calls there is no memory for, and counts them. Without it the service comes up with all of them, but the last have no variables: every
// request of such a call is refused, and it counts for the limits until its longest time is over. A fifth of the memory is left to everything else. Emergency calls go first.
func (p Plan) fit(calls []*Call) (kept []*Call, left int) {
	slices.SortStableFunc(calls, func(a, b *Call) int { return b.weight() - a.weight() })
	free, rows := p.memory()<<20/5*4, maxRows
	for i, c := range calls {
		need := dialogMemory + textMemory*(len(c.Caller.RouteSet)+len(c.Callee.RouteSet))
		for k, v := range c.Vars {
			need += variableMemory + textMemory*(len(k)+len(v))
		}
		free, rows = free-need, rows-len(c.Vars)
		if free < 0 || rows < 0 {
			return calls[:i], len(calls) - i
		}
	}
	return calls, 0
}

// slotRestored is the value of a slot of a call that was brought back. The slot of a new call holds the branch of its INVITE, so that a repetition of it is absorbed; the
// INVITE of an answered call is long past, and whatever comes with its Call-ID is another call.
const slotRestored = "restored"

// build makes the files Kamailio reads. The tables that belong to a call are made from the call itself and not saved, so they always agree with it; the
// profiles are those of the configuration that starts.
func (p Plan) build(calls []*Call) map[string][]byte {
	d, v := newTable(dialogHeader), newTable(varsHeader)
	hts := map[string]*tableWriter{}
	for _, t := range p.Tables() {
		hts[t] = newTable(htableHeader)
	}
	// a set of a table: a string, or a number
	set := func(table, key string, val any) {
		w := hts[table]
		if n, ok := val.(int); ok {
			w.row(key, 0, 1, fmt.Sprint(n), 0)
			return
		}
		w.row(key, 0, 0, val, 0)
	}
	for _, c := range calls {
		profiles := []string{p.Licensed}
		var trunk *Trunk
		if i := slices.IndexFunc(p.Trunks, func(t Trunk) bool { return t.Name == c.Vars["trunk_id"] }); i >= 0 {
			trunk = &p.Trunks[i]
			profiles = append(profiles, trunk.Profile)
		}
		ckey := c.Vars["ckey"]
		seq := c.Vars["pvs"]
		vars := map[string]string{}
		for k, x := range c.Vars {
			vars[k] = x
		}
		delete(vars, "pvn")
		delete(vars, "pvs")
		if trunk != nil && trunk.Preempt && seq != "" && len(seq) <= 10 && strings.Trim(seq, "0123456789") == "" && vars["emergency"] != "1" {
			vars["pvn"], vars["pvs"] = fmt.Sprint(trunk.Number), seq
			pk := vars["pvn"] + "_" + seq
			tier := 2 // an answered call; 4 is the last resort (route[PV_ADD_n])
			if vars["pvl"] == "1" {
				tier = 4
			}
			set(PreemptList(trunk.Number), seq, tier)
			set(PreemptTable, pk+"_c", c.CallID)
			set(PreemptTable, pk+"_f", c.Caller.Tag)
			set(PreemptTable, pk+"_t", c.Callee.Tag)
			set(PreemptTable, pk+"_q", vars["init_cseq"])
			set(PreemptTable, pk+"_k", ckey)
		}
		// The trunk may have another name or be gone in this configuration. Its requests are then taken from the address this SBC sent the call to, as from that
		// of a trunk that has only a name (route[TRUNK_SOURCE]).
		if a, _, _, ok := hostPort(vars["to_trunk"]); ok && vars["trunk_dyn"] != "1" {
			vars["trunk_dyn"], vars["trunk_ip"] = "1", a.String()
		}
		type prof struct {
			Name string `json:"name"`
			ID   string `json:"puid"`
		}
		var x struct {
			Profiles []prof `json:"profiles"`
		}
		for i, n := range profiles {
			x.Profiles = append(x.Profiles, prof{n, fmt.Sprintf("osbc-%d-%d-%d", c.Entry, c.ID, i)})
		}
		xdata, err := json.Marshal(x)
		if err != nil {
			panic(err) // strings
		}
		orNull := func(s string) string {
			if s == "" {
				return null
			}
			return s
		}
		req := c.ReqURI
		if req == "" {
			req = c.Callee.Contact
		}
		d.row(c.Entry, c.ID, c.CallID, c.From, c.Caller.Tag, c.To, c.Callee.Tag, c.Caller.CSeq, c.Callee.CSeq, orNull(c.Caller.RouteSet), orNull(c.Callee.RouteSet), c.Caller.Contact,
			c.Callee.Contact, c.Caller.Socket, c.Callee.Socket, c.State, c.Start, c.Timeout, c.SFlags, c.IFlags, orNull(c.ToRoute), req, string(xdata))
		names := make([]string, 0, len(vars))
		for k := range vars {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			v.row(c.Entry, c.ID, k, vars[k])
		}

		set(SlotTable, ckey, slotRestored)
		for _, r := range p.Rows {
			if x := vars[r.Var]; x != "" {
				set(r.Table, r.Before+ckey+r.After, x)
			}
		}
		if p.Topology {
			sum := md5.Sum([]byte(c.CallID)) //nolint:gosec // see the import
			k := "c:" + hex.EncodeToString(sum[:]) + ":"
			set(TopoTable, k+c.Caller.Tag, c.Caller.Contact)
			set(TopoTable, k+c.Callee.Tag, c.Callee.Contact)
		}
		if p.Record && vars["rec"] == "1" && vars["endcall"] != "1" {
			set(RecordTable, ckey, c.Caller.Tag+" "+c.CallID)
		}
		if p.I3 && vars["i3key"] != "" {
			ips := "," + vars["caller_ip"] + ","
			if a, _, _, ok := hostPort(vars["to_trunk"]); ok {
				ips += a.String() + ","
			}
			set(I3Table, vars["i3key"], strings.Join([]string{c.Caller.Tag, vars["i3c"], vars["i3i"], vars["i3from"], vars["i3to"], vars["i3tok"], ips}, " "))
		}
	}
	v.row(unusedEntry(calls), 0, unreadKey, "1")
	out := map[string][]byte{fileVersion: []byte(versionTable), fileDialogs: d.b.Bytes(), fileVars: v.b.Bytes()}
	for n, w := range hts {
		out[n] = w.b.Bytes()
	}
	return out
}
