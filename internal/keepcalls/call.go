// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Leg is one side of a call as the dialog module knows it.
type Leg struct {
	Tag      string `json:"tag"`
	Contact  string `json:"contact"`
	CSeq     string `json:"cseq"`
	RouteSet string `json:"route_set"`
	Socket   string `json:"socket"`
}

// Call is one dialog. The names are those of the dialog module's own listing (dlg.dump_file).
type Call struct {
	Entry   int               `json:"h_entry"`
	ID      int64             `json:"h_id"`
	CallID  string            `json:"call_id"`
	From    string            `json:"from_uri"`
	To      string            `json:"to_uri"`
	State   int               `json:"state"`
	Start   int64             `json:"start_ts"`
	Timeout int64             `json:"timeout"` // when its longest time is over (seconds since 1970)
	SFlags  int64             `json:"sflags"`
	IFlags  int64             `json:"iflags"`
	Caller  Leg               `json:"caller"`
	Callee  Leg               `json:"callee"`
	Vars    map[string]string `json:"variables"`
	ReqURI  string            `json:"-"` // not in the listing
	ToRoute string            `json:"-"`
	// silent and doubt are what the media relay says at the start (state.Silent, state.Doubt).
	silent, doubt bool
	// had says that the relay held the session of the call: of one in the copy, when the copy was made (Mark); of one that is brought back, at its start.
	had bool
}

// The states of a dialog (dlg_hash.h).
const (
	stateAnswered  = 3 // the 200 has passed, the ACK has not
	stateConfirmed = 4
	// hashSize is the dialog module's default (hash_size), which the script does not change: a call filed under another entry keeps Kamailio from starting
	hashSize = 4096
	// maxField is above every field the script lets a call have (a message has at most 64 KB)
	maxField = 65536
	// ReadBuffer is db_text's file_buffer_size in the script. Kamailio 6.1.5 reads every field of a table into that many bytes (without its escapes, so they do not
	// count), and one that fills it keeps the whole table from loading: then no call comes back. Its own default is 16384.
	ReadBuffer = 2 * maxField
)

// up says that the call was answered and has not ended.
func (c *Call) up() bool { return c.State == stateAnswered || c.State == stateConfirmed }

// check says why a call cannot be brought back. The variables are the ones without which the script refuses every request of the call.
func (c *Call) check() error {
	switch {
	case !c.up():
		return fmt.Errorf("it is not answered (state %d)", c.State)
	case c.CallID == "" || c.From == "" || c.To == "" || c.Caller.Tag == "" || c.Callee.Tag == "" || c.Caller.CSeq == "" || c.Callee.CSeq == "" || c.Caller.Contact == "" || c.Callee.Contact == "":
		return fmt.Errorf("a part that every call has is missing")
	case c.Entry != coreHash(c.CallID, hashSize):
		return fmt.Errorf("it is filed under the wrong entry")
	case c.ID <= 0 || c.ID > 1<<31-1 || c.Start <= 0 || c.Start > 1<<31-1: // its deadline is not looked at: every call gets a new one (keep)
		return fmt.Errorf("a number of it is out of range")
	}
	if _, err := strconv.ParseUint(c.Caller.CSeq, 10, 32); err != nil {
		return fmt.Errorf("its CSeq is no number")
	}
	if _, err := strconv.ParseUint(c.Callee.CSeq, 10, 32); err != nil {
		return fmt.Errorf("its CSeq is no number")
	}
	for _, v := range []string{"ckey", "caller_ip", "to_trunk", "to_caller", "init_cseq"} {
		if c.Vars[v] == "" {
			return fmt.Errorf("its variable %s is missing", v)
		}
	}
	for _, s := range []string{c.CallID, c.From, c.To, c.Caller.Tag, c.Callee.Tag, c.Caller.Contact, c.Callee.Contact, c.Caller.RouteSet, c.Callee.RouteSet, c.Caller.Socket, c.Callee.Socket, c.ReqURI, c.ToRoute} {
		if len(s) > maxField || strings.ContainsAny(s, "\x00\r\n") {
			return fmt.Errorf("a part of it cannot be a part of a message")
		}
	}
	for k, v := range c.Vars {
		if k == "" || len(k) > 64 || len(v) > maxField || strings.ContainsRune(v, 0) {
			return fmt.Errorf("a variable of it is damaged")
		}
	}
	return nil
}

// shorten drops the answer kept for a repeat when it is too long to be kept: the script then repeats a description without media.
func (c *Call) shorten() {
	if len(c.Vars["a_sdp"]) > maxField {
		delete(c.Vars, "a_sdp")
	}
}

// writable says that no field of a table that is made of this call is as long as ReadBuffer. The parts themselves are not (check); the entries that join them may be.
func (p Plan) writable(c *Call) bool {
	n := 2 * (len(c.CallID) + len(c.Caller.Tag) + len(c.Callee.Tag))
	for _, v := range p.CallState {
		n += 2*len(c.Vars[v]) + 1
	}
	for k, v := range c.Vars {
		if strings.HasPrefix(k, "i3") {
			n += len(v) + 1
		}
	}
	return n < ReadBuffer-1024 // what else an entry holds is short
}

// emergencyMarks are the variables that say that a call is to 911, has an emergency marker or was routed as an emergency.
var emergencyMarks = []string{"emergency", "urgent", "g911", "lostc", "xemg"}

// weight is 1 for an emergency call.
func (c *Call) weight() int {
	for _, v := range emergencyMarks {
		if c.Vars[v] == "1" {
			return 1
		}
	}
	return 0
}

// Variables that the script reads only while a call is being set up, and those it reads when the answer is repeated.
var (
	setUpOnly  = []string{"failover", "lovf", "oru", "rn1", "rn2", "rn3", "rn4", "rn5", "rn6", "rn7", "rset", "t_early", unreadKey}
	repeatOnly = []string{"a_sdp", "a_ct", "a_tt", "a_cseq", "a_via", "t_cseq", "t_ct", "t_rr", "t_via"}
)

// repeats is how long the far side may repeat its answer (RFC 3261, 13.3.1.4: 32 seconds), and some more.
const repeats = time.Minute

// trim leaves out the variables that nothing asks for any more: every one is a row, and takes memory at the start.
func (c *Call) trim(now time.Time) {
	for _, k := range setUpOnly {
		delete(c.Vars, k)
	}
	if c.State == stateConfirmed && now.Sub(time.Unix(c.Start, 0)) > repeats {
		for _, k := range repeatOnly {
			delete(c.Vars, k)
		}
	}
}

// coreHash is Kamailio's core_hash() of one string: the entry of the table a dialog is filed under.
func coreHash(s string, size uint32) int {
	var h, v uint32
	i := 0
	for ; i+4 <= len(s); i += 4 {
		v = uint32(s[i])<<24 + uint32(s[i+1])<<16 + uint32(s[i+2])<<8 + uint32(s[i+3])
		h += v ^ (v >> 3)
	}
	v = 0
	for ; i < len(s); i++ {
		v = v<<8 + uint32(s[i])
	}
	h += v ^ (v >> 3)
	h = (h + (h >> 11)) + ((h >> 13) + (h >> 23))
	return int(h & (size - 1))
}

// The columns of the dialog module's tables (version 7 and 1).
const (
	dialogHeader = "id(int,auto) hash_entry(int) hash_id(int) callid(string) from_uri(string) from_tag(string) to_uri(string) to_tag(string) caller_cseq(string) callee_cseq(string) " +
		"caller_route_set(string,null) callee_route_set(string,null) caller_contact(string) callee_contact(string) caller_sock(string) callee_sock(string) state(int) start_time(int) " +
		"timeout(int) sflags(int) iflags(int) toroute_name(string,null) req_uri(string) xdata(string,null)"
	varsHeader    = "id(int,auto) hash_entry(int) hash_id(int) dialog_key(string) dialog_value(string,null)"
	versionTable  = "id(int,auto) table_name(string) table_version(int)\n1:dialog:7\n2:dialog_vars:1\n"
	htableHeader  = "id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int,null)"
	maxListedLine = 4 << 20
)

// parseSaved reads what the dialog module wrote when it ended. The number is of the rows that could not be read; cut says the writer was stopped.
func parseSaved(dialogs, vars []byte) (calls []*Call, bad int, cut bool, err error) {
	d, err := parseTable(dialogs)
	if err != nil {
		return nil, 0, false, fmt.Errorf("the calls: %w", err)
	}
	ix, err := d.index("hash_entry", "hash_id", "callid", "from_uri", "from_tag", "to_uri", "to_tag", "caller_cseq", "callee_cseq", "caller_route_set", "callee_route_set", "caller_contact",
		"callee_contact", "caller_sock", "callee_sock", "state", "start_time", "timeout", "sflags", "iflags", "toroute_name", "req_uri")
	if err != nil {
		return nil, 0, false, fmt.Errorf("the calls: %w", err)
	}
	type key struct{ e, i string }
	byID := map[key]*Call{}
	bad = d.bad
	for _, r := range d.rows {
		f := func(i int) string { return r[ix[i]] }
		c := &Call{
			CallID: f(2), From: f(3), To: f(5), ReqURI: f(21), ToRoute: f(20), Vars: map[string]string{},
			Caller: Leg{Tag: f(4), CSeq: f(7), RouteSet: f(9), Contact: f(11), Socket: f(13)},
			Callee: Leg{Tag: f(6), CSeq: f(8), RouteSet: f(10), Contact: f(12), Socket: f(14)},
		}
		ok := true
		num := func(i int) int64 {
			n, err := strconv.ParseInt(f(i), 10, 64)
			ok = ok && err == nil
			return n
		}
		c.Entry, c.ID, c.State = int(num(0)), num(1), int(num(15))
		c.Start, c.Timeout, c.SFlags, c.IFlags = num(16), num(17), num(18), num(19)
		if !ok {
			bad++
			continue
		}
		calls = append(calls, c)
		byID[key{f(0), f(1)}] = c
	}
	v, err := parseTable(vars)
	if err != nil {
		return nil, 0, false, fmt.Errorf("the variables of the calls: %w", err)
	}
	vx, err := v.index("hash_entry", "hash_id", "dialog_key", "dialog_value")
	if err != nil {
		return nil, 0, false, fmt.Errorf("the variables of the calls: %w", err)
	}
	cut = d.cut || v.cut
	for _, r := range v.rows {
		if c := byID[key{r[vx[0]], r[vx[1]]}]; c != nil {
			c.Vars[r[vx[2]]] = strings.TrimSuffix(r[vx[3]], "\x00") // see null: how this package writes the empty string
		} else if r[vx[2]] != unreadKey {
			cut = true // of a call that is not there: only one of the two tables was written
		}
	}
	return calls, bad + v.bad, cut, nil
}

// parseCopy reads the listing of dlg.dump_file: a line of JSON a call, and the lines of Mark. A line that is not whole is left out and counted.
func parseCopy(b []byte) (calls []*Call, bad int) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 65536), maxListedLine)
	had := map[place]bool{}
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		if mark, is := bytes.CutPrefix(sc.Bytes(), []byte(heldMark)); is {
			var at place
			if s, whole := strings.CutSuffix(string(mark), ";"); whole {
				if _, err := fmt.Sscanf(s, "%d:%d", &at.Entry, &at.ID); err == nil {
					had[at] = true
				}
			}
			continue
		}
		c := &Call{}
		if json.Unmarshal(sc.Bytes(), c) != nil {
			bad++
			continue
		}
		calls = append(calls, c)
	}
	if sc.Err() != nil {
		bad++
	}
	for _, c := range calls {
		c.had = had[place{c.Entry, c.ID}]
	}
	return calls, bad
}

// hostPort is the address in a SIP URI that names one ("sip:192.0.2.1:5071;transport=tls", also with a user), and its transport. The port is 0 when the URI has none.
func hostPort(uri string) (addr netip.Addr, port uint16, transport string, ok bool) {
	scheme, rest, found := strings.Cut(uri, ":")
	if !found || scheme != "sip" && scheme != "sips" {
		return addr, 0, "", false
	}
	rest, params, _ := strings.Cut(rest, ";")
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	rest, _, _ = strings.Cut(rest, "?")
	for _, p := range strings.Split(params, ";") {
		if v, is := strings.CutPrefix(strings.ToLower(p), "transport="); is {
			transport = v
		}
	}
	host := rest
	if h, p, err := net.SplitHostPort(rest); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return addr, 0, "", false
		}
		host, port = h, uint16(n)
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return addr, port, transport, err == nil
}

// uriHost is the host of a SIP URI: an address in canonical text, or a name in lower case (named); "" when the URI says none.
func uriHost(uri string) (host string, named bool) {
	_, rest, found := strings.Cut(uri, ":")
	if !found {
		return "", false
	}
	if a, _, _, ok := hostPort(uri); ok {
		return a.String(), false
	}
	rest, _, _ = strings.Cut(rest, ";")
	rest = rest[strings.LastIndexByte(rest, '@')+1:]
	rest, _, _ = strings.Cut(rest, "?")
	if h, _, err := net.SplitHostPort(rest); err == nil {
		rest = h
	}
	if rest = strings.ToLower(rest); strings.ContainsAny(rest, "[]:") {
		return "", false
	}
	return rest, rest != ""
}

// reachCaller gives a caller on TCP or TLS a way to be reached. What the SBC knew is the far end of the caller's connection, which went with the old process:
// nobody listens there. The caller's Contact names the port it does listen on (RFC 3261, 12.1.1), and it is used when it is at the same address: the SBC never
// sends to an address the call did not come from. False says that there is no such way: a BYE of the other side does not reach this caller.
func (c *Call) reachCaller(tlsCallers []string) (reachable bool) {
	was, _, tr, ok := hostPort(c.Vars["to_caller"])
	if !ok || tr != "tcp" && tr != "tls" {
		return true
	}
	at, port, _, ok := hostPort(c.Caller.Contact)
	if !ok || at != was || tr == "tls" && !slices.Contains(tlsCallers, at.String()) {
		return false
	}
	if port == 0 {
		port = 5060
		if tr == "tls" {
			port = 5061
		}
	}
	c.Vars["to_caller"] = "sip:" + netip.AddrPortFrom(at, port).String() + ";transport=" + tr
	return true
}
