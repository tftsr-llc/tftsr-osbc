// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"crypto/md5" //nolint:gosec // the script files a call under the MD5 of its Call-ID; nothing is protected by it
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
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
	// SlotTable is the call slots, TopoTable the contacts of topology hiding, RecordTable the calls marked for recording, I3Table the identifiers for i3 logging.
	SlotTable   = "calls"
	TopoTable   = "topo"
	RecordTable = "recq"
	I3Table     = "i3call"
	// What the script writes of a call when it is answered: what is known of it (UpTable), its age and the list of the long ones, when it was answered and when it began
	// (for the list of calls), and what a transfer names it by (TransferTable).
	UpTable       = "up"
	AgeTable      = "age"
	LongTable     = "longc"
	LiveTable     = "live"
	SourceTable   = "src"
	TransferTable = "xdlg"
)

// The variables of an UpTable entry that are the far side's to choose, and are written in hexadecimal (render.callHex).
var hexState = []string{"m_tag"}

// Trunk is a trunk whose calls are counted.
type Trunk struct {
	Name    string `json:"name"`
	Number  int    `json:"number"`  // its place among the capped trunks
	Profile string `json:"profile"` // the dialog profile its calls are counted in
}

// VarRow is a row that each call has in a table and that holds no more than one of its variables: a node that ended has the variable with the call, not the table. The key
// is the key of the call (its variable ckey) between Before and After. A call without the variable has no row.
type VarRow struct {
	Table  string `json:"table"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Var    string `json:"var"`
}

// ExpectTable is the transfers that are expected (route[XFER_KEEP]): the call a 911 center sends after a REFER keeps its place past the limits.
const ExpectTable = "xfer"

// Configured is a trunk of the configuration that starts, as far as a call that was up under another one asks.
type Configured struct {
	Name string `json:"name"`
	// Learned says that the address of the trunk is the one its first reply came from (no address is written for it).
	Learned bool `json:"learned,omitempty"`
	// Media is the words of its media_source.
	Media string `json:"media,omitempty"`
	// Dests is where calls to the trunk are sent, as written: its host, its alternates and the elements of proxy sets it calls; addresses in canonical text, names
	// in lower case.
	Dests []string `json:"dests,omitempty"`
}

// Plan is what the configuration that starts wants of the calls that are brought back. The renderer writes it into kamailio.cfg, so that it is always the plan of
// the script that starts.
type Plan struct {
	Licensed string  `json:"licensed"` // the profile every call is counted in
	Trunks   []Trunk `json:"trunks,omitempty"`
	// All is every trunk there is.
	All      []Configured `json:"all,omitempty"`
	Topology bool         `json:"topology,omitempty"`
	Record   bool         `json:"record,omitempty"`
	I3       bool         `json:"i3,omitempty"`
	Pair     bool         `json:"pair,omitempty"`
	// CallState is the variables of an UpTable entry in their order, after the three identifiers of the dialog; "" is a place that stays empty. Empty: the script keeps
	// no such tables.
	CallState []string `json:"call_state,omitempty"`
	// MaxCall is the age in seconds at which a call is reported as long. Nothing ends it.
	MaxCall int `json:"max_call,omitempty"`
	// Refer says that transfers are on: TransferTable is read.
	Refer bool `json:"refer,omitempty"`
	// Rows are the tables that are made of variables alone.
	Rows []VarRow `json:"rows,omitempty"`
	// TLSCallers are the addresses of the trunks the SBC can open a TLS connection to: a call from one of them is reached at its Contact when its own connection is gone.
	TLSCallers []string `json:"tls_callers,omitempty"`
	// Memory is the size of the shared memory the service starts with, in megabytes.
	Memory int `json:"memory,omitempty"`
	// Relay is the control address of the media relay on this host; empty when the relay is on another one.
	Relay string `json:"relay,omitempty"`
	// now is when the start is (seconds since 1970), for the ages.
	now int64
	// before is Dests of each trunk in the plan of the last start that was confirmed, the one the calls were set up under or brought back by; nil when not known.
	before map[string][]string
}

func (p Plan) dests() map[string][]string {
	out := map[string][]string{}
	for _, t := range p.All {
		out[t.Name] = t.Dests
	}
	return out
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
	if len(p.CallState) > 0 {
		out = append(out, UpTable, AgeTable, LongTable, LiveTable, SourceTable)
	}
	if p.Refer {
		out = append(out, TransferTable, ExpectTable)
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
	stateMemory    = 2000 // the entries of the tables of CallState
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
		if len(p.CallState) > 0 {
			need += stateMemory
		}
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
// INVITE of an answered call is long past, and whatever comes with its Call-ID is another call. No branch has a space in it.
const slotRestored = "restored call"

// state is what route[UP_KEEP] and the dialog's start wrote of an answered call. A call that is older than the age at which it is reported is in the list of the long
// ones at once; the age of a younger one is counted from this start.
func (p Plan) state(set func(table, key string, val any), c *Call, vars map[string]string, ckey string) {
	up := []string{hexa(c.CallID), hexa(c.Caller.Tag), hexa(c.Callee.Tag)}
	for _, v := range p.CallState {
		x := vars[v]
		if slices.Contains(hexState, v) {
			x = hexa(x)
		}
		up = append(up, x)
	}
	set(UpTable, ckey, strings.Join(up, "|"))
	if p.MaxCall > 0 && p.now-c.Start >= int64(p.MaxCall) {
		set(LongTable, ckey, c.CallID)
	} else {
		set(AgeTable, ckey, c.CallID)
	}
	since := fmt.Sprint(c.Start)
	set(LiveTable, ckey, since+"|"+vars["trunk_id"]+"|"+c.CallID)
	set(SourceTable, ckey, since+"|"+vars["caller_ip"]+"|"+c.CallID)
}

// transferEntry is what route[XDLG_KEEP] wrote: the caller's address, the trunk, the two tags, whether it is an emergency (marked at all, and verified) and the caller's
// link.
func transferEntry(c *Call, vars map[string]string) string {
	mark := func(names ...string) string {
		for _, n := range names {
			if vars[n] == "1" {
				return "1"
			}
		}
		return "0"
	}
	return strings.Join([]string{vars["caller_ip"], vars["trunk_id"], hexa(c.Caller.Tag), hexa(c.Callee.Tag), mark("urgent", "emergency", "g911", "lostc"),
		mark("emergency", "g911", "lostc", "xemg"), vars["cri"]}, "|")
}

func hexa(s string) string { return hex.EncodeToString([]byte(s)) }

// reconfigured marks a call that is brought back, and holds what it has of the old configuration against the one that starts. The script asks the current one
// whether the addresses of such a call are still trusted before it lets one change the media or transfer the call (route[KEPT_TRUST]).
//
// was_ip is the address this SBC sent the call to. Requests from it are taken as the trunk's, trusted or not, so that its BYE and ACK always end the call.
func (p Plan) reconfigured(vars map[string]string) {
	was := vars["was_ip"]
	delete(vars, "was_ip")
	out := vars["kdest"] == keptGone // taken out at an earlier restart: what was configured then is not known any more
	delete(vars, "kdest")
	vars["kept"] = "1"
	if vars["trunk_dyn"] == "1" && vars["trunk_ip"] != "" {
		was = vars["trunk_ip"]
	} else if was == "" {
		if a, _, _, ok := hostPort(vars["to_trunk"]); ok {
			was = a.String()
		}
	}
	i := slices.IndexFunc(p.All, func(t Configured) bool { return t.Name == vars["trunk_id"] })
	to, named := uriHost(vars["to_trunk"])
	mark := func(still bool) {
		if to == "" {
			return
		}
		vars["kdest"] = keptGone
		if still {
			vars["kdest"] = keptOK
		}
	}
	if i < 0 {
		mark(false) // nothing says where it may send now: an address is asked about, and at the restarts after this one too
		// The trunk has another name or is gone: its requests are taken from that address, as those of a trunk that has only a name (route[TRUNK_SOURCE]).
		if a, _, _, ok := hostPort(vars["to_trunk"]); ok && vars["trunk_dyn"] != "1" {
			vars["trunk_dyn"], vars["trunk_ip"] = "1", a.String()
		}
		if was != "" {
			vars["was_ip"] = was
		}
		return
	}
	t := p.All[i]
	// the words only speak at the next offer: no audio that flows is touched
	delete(vars, "tsrc")
	if t.Media != "" {
		vars["tsrc"] = t.Media
	}
	// the address the call was sent to is not doubted while the trunk still sends there, whatever it lists as the sources of its requests
	before, known := p.before[t.Name]
	// a trunk that the start before did not have was removed, or renamed, since this call was set up: what it sends to now says nothing about the call
	still := p.stillSends(t, before, to, named, out || p.before != nil && !known)
	mark(still)
	if t.Learned {
		if !still && was != "" {
			vars["was_ip"] = was
		}
		return
	}
	vars["trunk_dyn"] = "0"
	delete(vars, "trunk_ip")
	if was != "" {
		vars["was_ip"] = was
	}
}

// The values of the variable kdest of a call that was brought back (route[KEPT_TRUST]).
const (
	keptOK   = "ok"   // the trunk still sends calls to where this one was sent
	keptGone = "gone" // it does not
)

// stillSends says whether the trunk still sends calls to where this one was sent: to is that address, or the host name when named. before is what the trunk sent to
// when the call was set up. An address that was not written then came from one of its names.
func (p Plan) stillSends(t Configured, before []string, to string, named, out bool) bool {
	switch {
	case to == "":
		return false
	case slices.Contains(t.Dests, to):
		return true
	case named || out || slices.Contains(before, to):
		return false
	}
	isName := func(s string) bool { _, err := netip.ParseAddr(s); return err != nil }
	if before == nil {
		return slices.ContainsFunc(t.Dests, isName)
	}
	names := 0
	for _, d := range before {
		if isName(d) {
			if !slices.Contains(t.Dests, d) {
				return false
			}
			names++
		}
	}
	return names > 0
}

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
		vars := map[string]string{}
		for k, x := range c.Vars {
			vars[k] = x
		}
		p.reconfigured(vars)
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
		if len(p.CallState) > 0 {
			p.state(set, c, vars, ckey)
		}
		if p.Refer {
			set(TransferTable, ckey, transferEntry(c, vars))
		}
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
