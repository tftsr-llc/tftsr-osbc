// SPDX-License-Identifier: AGPL-3.0-only

// Package sigstatus is what the management service may know about the signalling service and the media relay. The management service runs
// without privilege and cannot ask systemd or the signalling service's control socket; a small root helper (osbc-sigstatus) does, and publishes
// the answers as a file the management service reads. A file that is old is said to be old: a helper that stopped is itself something to alarm on.
package sigstatus

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// DefaultFile is where the helper publishes.
const DefaultFile = "/run/osbc-sigstatus/status.json"

// MaxAge is how old a published status may be and still be taken for the state of the services (the helper runs every 30 s).
const MaxAge = 2 * time.Minute

// ErrStale says the published status is older than MaxAge.
var ErrStale = errors.New("sigstatus: the published status is stale")

// Service is one systemd unit as the helper saw it.
type Service struct {
	Present bool `json:"present"` // the unit exists (a relay on another host has no unit here)
	Active  bool `json:"active"`
	// Changing says that it is being stopped, or is at the last steps of its start. It may well take calls: before a stop the signalling service waits for the calls that
	// are being set up (docs/KEEP-CALLS.md).
	Changing bool   `json:"changing,omitempty"`
	State    string `json:"state"` // systemd's ActiveState
	Restarts int    `json:"restarts"`
}

// Serves says that the service may answer.
func (s Service) Serves() bool { return s.Active || s.Changing }

// ReaperStuck is the exit status of osbc-reaper when sessions it released are still in the relay.
const ReaperStuck = 3

// ReaperKept is the exit status of osbc-reaper when quiet sessions without a dialog stay because nothing proves that their calls have ended.
const ReaperKept = 4

// Status is the published state.
type Status struct {
	Version  int       `json:"version"`
	Time     time.Time `json:"time"`
	Kamailio Service   `json:"kamailio"`
	Relay    Service   `json:"relay"`
	// ReaperStuck says the last run of osbc-reaper found that sessions it had released are still in the relay.
	ReaperStuck bool `json:"reaper_stuck,omitempty"`
	// ReaperKept says the last run of osbc-reaper kept quiet sessions without a dialog, whose calls may be up.
	ReaperKept bool `json:"reaper_kept,omitempty"`
	// CountersOK says the counters were read; when it is false they are not empty, they are unknown.
	CountersOK bool             `json:"counters_ok"`
	Counters   map[string]int64 `json:"counters,omitempty"`
	// TLSKnown says the table tlsok was read (it exists only when a TLS trunk is configured). TLSOK is its entries: the addresses of TLS trunks
	// that showed a certificate naming the trunk.
	TLSKnown bool     `json:"tls_known"`
	TLSOK    []string `json:"tls_ok,omitempty"`
	// DNSKnown says the resolver's file was read (it is there only when the configuration has host names). DNS is what the resolver last found of each of them, in
	// lower case, and DNSRun the time of its last complete run.
	DNSKnown bool               `json:"dns_known,omitempty"`
	DNS      map[string]DNSName `json:"dns,omitempty"`
	DNSRun   time.Time          `json:"dns_run,omitzero"`
	// DNSUnkept is since when the resolver's file cannot be written to the disk: what it knows is lost with the next start of the host.
	DNSUnkept time.Time `json:"dns_unkept,omitzero"`
	// Maintenance is the refusal the running service gives while quiesced, 0 when it takes calls; nil when it is not known.
	Maintenance *int `json:"maintenance,omitempty"`
	// Dialogs says when the call IDs of the dialogs were last listed (and how many there were): the listing is what keeps the relay's sessions from
	// being released, so a listing that stops being made is something to alarm on. Nil when the last attempt failed or Kamailio is not running.
	Dialogs *DialogsInfo `json:"dialogs,omitempty"`
	// Calls is how many calls there are, as the copy of the calls was last made (osbc-keepcalls watch); nil when none was made in the last minute.
	Calls *keepcalls.Now `json:"calls,omitempty"`
	// Restored is what the last start of the signalling service brought back of the calls that were up before it; nil when nothing says it.
	Restored *keepcalls.Result `json:"restored,omitempty"`
	// Certs are the end dates of the certificates the TLS configuration names; CertsKnown says the configuration was there to be read (without TLS there is
	// nothing to watch, and no alarm about it to clear).
	CertsKnown bool       `json:"certs_known"`
	Certs      []CertInfo `json:"certs,omitempty"`
	// Shmem is how much of the signalling service's shared memory is in use (the dialogs, the transactions and the tables live there: at 100% calls fail);
	// nil when it could not be read.
	Shmem *MemUsage `json:"shmem,omitempty"`
	// Ports is how many of the media relay's ports are bound; nil when it could not be read (a relay on another host has none here).
	Ports *PortUsage `json:"ports,omitempty"`
	// Media is what the watch over the sources of media saw (osbc-reaper); nil when there is no current report.
	Media *MediaInfo `json:"media,omitempty"`
	// Lost is the state of the LoST sidecar (docs/LOST.md); nil on a host that has none.
	Lost *LostInfo `json:"lost,omitempty"`
	// LongCalls are the Call-IDs of the calls that have been up longer than max_call_seconds (they go on; a person or a BYE ends a call); nil when not known.
	LongCalls *[]string `json:"long_calls,omitempty"`
	// RingingLong counts the calls that have rung for longer than RingingLongAge, by source; nil when not known.
	RingingLong *[]Ringing `json:"ringing_long,omitempty"`
	// What follows is only there on a host with the SNMPv3 agent (CollectTrunks).
	// KamailioSince is when the signalling service was started, which is when its counters began.
	KamailioSince time.Time `json:"kamailio_since,omitzero"`
	// Addresses are the addresses of the trunks that have more than one, as the signalling service checks them (AddressKey), and whether calls are sent to each.
	Addresses map[string]bool `json:"addresses,omitempty"`
	// CappedCalls are the calls held at each trunk that has a limit of calls, in the order of the names of those trunks.
	CappedCalls []int `json:"capped_calls,omitempty"`
	// CappedTime is when they were counted, which is not at every publish.
	CappedTime time.Time `json:"capped_time,omitzero"`
}

// DialogsInfo is what the status says of the listing of the dialogs.
type DialogsInfo struct {
	Time  time.Time `json:"time"`
	Count int       `json:"count"`
	// Listed is how many dialogs the service lists: the calls up, those being set up that are in no count, and those ended and not yet removed.
	// A drain waits for it; the dashboard shows Count.
	Listed int `json:"listed,omitempty"`
	// Early are those of Count that are being set up (no answer yet); absent when that was not read.
	Early *int `json:"early,omitempty"`
}

// MemUsage is the use of the signalling service's shared memory, in bytes.
type MemUsage struct {
	Used    int64 `json:"used"`
	Total   int64 `json:"total"`
	Percent int   `json:"percent"`
}

// PortUsage is the use of the relay's port range.
type PortUsage struct {
	Used    int `json:"used"`
	Total   int `json:"total"`
	Percent int `json:"percent"`
}

// ProcTables are the kernel's tables of bound UDP ports and RelayConf is the relay's configuration (variables so that the tests can point them elsewhere).
var (
	ProcTables = []string{"/proc/net/udp", "/proc/net/udp6"}
	RelayConf  = "/etc/rtpengine/rtpengine.conf"
)

// DialogsFile is where the call IDs of the dialogs are published, next to the status.
const DialogsFile = "/run/osbc-sigstatus/dialogs.json"

// MaxDialogsAge is how old a published listing of the dialogs may be and still be taken for the dialogs there are.
const MaxDialogsAge = 90 * time.Second

// maxCallID is the longest Call-ID the signalling service accepts in an initial INVITE (the script refuses an identity value of more than 1024 bytes).
const maxCallID = 1024

// maxDialogs bounds the listing: the dialog table of the signalling service holds fewer.
const maxDialogs = 200000

// maxDialogsFile bounds the published listing, at more than the largest one the signalling service can give, so that no listing is published that its readers
// refuse (the reaper would then release nothing, with nothing that says so). The Call-IDs of one listing are at most one reply of the control socket
// (binrpc.MaxReply); JSON writes a byte of one in two at most (no HTML escapes), and each is there twice (call_ids and calls). The rest of an entry of
// calls (a trunk, an address, two times and the names of the fields) is under 600 bytes.
const maxDialogsFile = 4*binrpc.MaxReply + 600*maxDialogs

// Dialogs is the call IDs of the dialogs the signalling service holds, as of Time.
type Dialogs struct {
	Version int       `json:"version"`
	Time    time.Time `json:"time"`
	CallIDs []string  `json:"call_ids"`
	// Up is how many of them are calls that are up (active and early dialogs, the service's own count). The list also holds the dialogs that were
	// ended and are not yet removed, which keep their relay sessions a moment and are no calls. Nil in a file of an older version.
	Up *int `json:"up,omitempty"`
	// Early are those of Up that are being set up. It is for the status, and not in this file.
	Early int `json:"-"`
	// Calls are the same dialogs for a person to read (see Calls).
	Calls []Call `json:"calls,omitempty"`
}

// Run runs a command and returns its standard output.
type Run func(name string, args ...string) ([]byte, error)

const kamailioCtl = "unix:/run/kamailio/kamailio_ctl"

// ControlSocket is the control socket of the signalling service, as kamcmd takes it.
const ControlSocket = kamailioCtl

// a name is at most a trunk name, "|", a host name (253) and a port: 32 + 1 + 253 + 1 + 5, with room
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.:|\[\]-]{1,320}$`)

// at most 1000 trunks of 8 addresses
const maxEntries = 10000

// ParseDump reads the output of `kamcmd htable.dump TABLE`: the integer entries by name. Text entries are left out.
func ParseDump(b []byte) (map[string]int64, error) {
	out := map[string]int64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var name, value string
	haveName, haveValue := false, false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch k {
		case "name":
			name, haveName, haveValue = v, true, false
		case "value":
			value, haveValue = v, true
		case "type":
			if v == "int" && haveName && haveValue {
				if !nameRe.MatchString(name) {
					return nil, fmt.Errorf("sigstatus: an entry name that is not one of ours (%d bytes)", len(name))
				}
				n, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("sigstatus: %q is not a number", value)
				}
				if len(out) >= maxEntries {
					return nil, errors.New("sigstatus: too many entries")
				}
				out[name] = n
			}
			haveName, haveValue = false, false
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func unit(run Run, name string) Service {
	b, err := run("systemctl", "show", name, "-p", "LoadState,ActiveState,SubState,NRestarts")
	if err != nil {
		return Service{}
	}
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			kv[k] = v
		}
	}
	s := Service{Present: kv["LoadState"] == "loaded", State: clip(kv["ActiveState"])}
	n, err := strconv.Atoi(kv["NRestarts"])
	if err == nil && n >= 0 {
		s.Restarts = n
	}
	s.Active = s.Present && err == nil && n >= 0 && kv["ActiveState"] == "active"
	s.Changing = s.Present && err == nil && n >= 0 && (kv["ActiveState"] == "deactivating" || kv["ActiveState"] == "activating" && kv["SubState"] == "start-post")
	return s
}

func clip(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e {
			return -1
		}
		return r
	}, s)
}

// Collect asks systemd about the two services and the signalling service about its tables. What cannot be read is recorded as unknown.
func Collect(run Run, now time.Time) Status {
	st := Status{Version: 1, Time: now.UTC(), Kamailio: unit(run, "kamailio"), Relay: unit(run, "rtpengine")}
	// without TLS there are no certificates (and the alarms end); a configuration that cannot be read is not known, and nothing is cleared
	if certs, err := ReadCerts(TLSConfig, CertDir); err == nil {
		st.CertsKnown, st.Certs = true, certs
	}
	if st.Relay.Present { // a relay on another host has its ports elsewhere, and the packaged configuration here says nothing about them
		st.Ports = ports()
		if m, err := ReadMedia(MediaFile, now); err == nil {
			st.Media = &m
		}
		if b, err := run("systemctl", "show", "osbc-reaper", "-p", "ExecMainStatus"); err == nil {
			st.ReaperStuck = strings.TrimSpace(string(b)) == "ExecMainStatus="+strconv.Itoa(ReaperStuck)
			st.ReaperKept = strings.TrimSpace(string(b)) == "ExecMainStatus="+strconv.Itoa(ReaperKept)
		}
	}
	st.Lost = collectLost() // the sidecar is a service of its own: it is asked whether or not the signalling service runs
	calls, restored := keptCalls(now)
	st.Restored = restored // what the last start lost is said also when the service does not run: one that keeps ending is when calls are lost
	if !st.Kamailio.Serves() {
		return st // nothing to ask a service that is not running
	}
	st.Calls = calls
	if stats, err := table(run, "stats"); err == nil {
		st.CountersOK, st.Counters = true, stats
	}
	st.Shmem = shmem(run)
	if code, err := RunningMaintenance(run); err == nil {
		st.Maintenance = &code
	}
	if tls, err := table(run, "tlsok"); err == nil {
		st.TLSKnown = true
		for k := range tls {
			st.TLSOK = append(st.TLSOK, k)
		}
		sort.Strings(st.TLSOK)
	}
	if b, err := run("kamcmd", "-s", kamailioCtl, "htable.dump", "longc"); err == nil && !refused(b) {
		ids := textValues(b)
		st.LongCalls = &ids
	}
	// the newer copy, and what can be read of it when an entry is damaged
	if f, _ := hostdns.Newest(DNSFile, DNSCopy); f.Done != 0 || len(f.Names) > 0 {
		st.DNSKnown, st.DNS, st.DNSRun, st.DNSUnkept = true, dnsNames(f), clockTime(f.Done), clockTime(f.Unkept)
	}
	return st
}

// CallsNow and CallsRestored are what osbc-keepcalls publishes (variables so that the tests can point them elsewhere), and maxCallsAge is how old the number of the calls may be.
var (
	CallsNow      = keepcalls.NowFile
	CallsRestored = keepcalls.ResultFile
)

const maxCallsAge = time.Minute

func keptCalls(now time.Time) (*keepcalls.Now, *keepcalls.Result) {
	n, r := &keepcalls.Now{}, &keepcalls.Result{}
	if err := keepcalls.ReadJSON(CallsNow, n); err != nil || now.Sub(n.Time) > maxCallsAge || n.Time.After(now.Add(maxCallsAge)) {
		n = nil
	}
	if err := keepcalls.ReadJSON(CallsRestored, r); err != nil || r.Time.After(now.Add(maxCallsAge)) {
		return n, nil
	}
	r.Problem = keepcalls.Clean(r.Problem)
	if r.Earlier != nil {
		r.Earlier.Problem = keepcalls.Clean(r.Earlier.Problem)
	}
	return n, r
}

// DNSFile and DNSCopy are the resolver's file and its copy in memory (a test points them elsewhere).
var DNSFile, DNSCopy = hostdns.StatePath, hostdns.RunPath

// What the resolver says of a host name (osbc-dns).
const (
	DNSResolved  = 1
	DNSLastKnown = 2 // it did not resolve, and calls go to its last known address
	DNSNone      = 3 // no address is known, and calls are not sent to it
)

// DNSName is what is known of a host name. The two times are there while it does not resolve.
type DNSName struct {
	State int `json:"state"`
	// Gone says that a name server answered that the name has no address; otherwise none answered.
	Gone bool `json:"gone,omitempty"`
	// SendEnd is until when calls go to the last known address, FromEnd until when calls from the last known addresses are taken (zero: none was ever known).
	SendEnd time.Time `json:"send_end,omitzero"`
	FromEnd time.Time `json:"from_end,omitzero"`
	// Addrs are the last known addresses, and Use is the one calls go to. Old is the one before, where a call goes that Use does not take: it is there only when
	// the name moved shortly before the servers fell silent.
	Addrs []string `json:"addrs,omitempty"`
	Use   string   `json:"use,omitempty"`
	Old   string   `json:"old,omitempty"`
	// Full is the name of the search list that has an address, while the name itself has none.
	Full string `json:"full,omitempty"`
}

// nameChars are those of a host name (the file is the signalling service's, and its text gets into an alarm).
const nameChars = "abcdefghijklmnopqrstuvwxyz0123456789.-_"

func dnsNames(f *hostdns.File) map[string]DNSName {
	out := map[string]DNSName{}
	for name, n := range f.Names {
		d := DNSName{State: DNSNone, Gone: n.Verdict == hostdns.Gone, SendEnd: clockTime(n.SendEnd), FromEnd: clockTime(n.FromEnd)}
		switch {
		case n.Verdict == hostdns.Answered:
			d.State = DNSResolved
		case n.Use.IsValid():
			d.State = DNSLastKnown
		}
		if d.State != DNSResolved {
			for _, a := range n.Addrs {
				if a.State != hostdns.Moved {
					d.Addrs = append(d.Addrs, a.IP.String())
				}
			}
		}
		if d.State == DNSLastKnown {
			d.Use = n.Use.String()
			if n.Old != nil && n.OldEnd != 0 {
				d.Old = n.Old.IP.String()
			}
		}
		if d.Gone && len(n.Full) <= 253 && strings.HasPrefix(n.Full, name+".") && strings.Trim(n.Full, nameChars) == "" {
			d.Full = n.Full
		}
		out[name] = d
	}
	return out
}

// clockTime is a time of day of the resolver's file, zero for none.
func clockTime(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0).UTC()
}

// shmem reads `kamcmd stats.get_statistics shmem:` (the memory in use, fragmentation included, against the total), or nil when it cannot be read or makes no sense.
func shmem(run Run) *MemUsage {
	b, err := run("kamcmd", "-s", kamailioCtl, "stats.get_statistics", "shmem:")
	if err != nil {
		return nil
	}
	return ParseShmem(b)
}

// ParseShmem reads the output of `kamcmd stats.get_statistics shmem:`.
func ParseShmem(b []byte) *MemUsage {
	var used, total int64 = -1, -1
	seenUsed, seenTotal := false, false
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok || (k != "shmem:real_used_size" && k != "shmem:total_size") {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 || n > 1<<50 {
			return nil
		}
		if k == "shmem:total_size" {
			if seenTotal {
				return nil // a figure given twice is not a reading
			}
			total, seenTotal = n, true
		} else {
			if seenUsed {
				return nil
			}
			used, seenUsed = n, true
		}
	}
	if total <= 0 || used < 0 || used > total {
		return nil
	}
	return &MemUsage{Used: used, Total: total, Percent: int(used * 100 / total)}
}

// ports reads the use of the relay's port range, or nil when it cannot (the relay is on another host, the tables are not readable).
func ports() *PortUsage {
	lo, hi, err := relay.PortRange(RelayConf)
	if err != nil {
		return nil
	}
	u, err := relay.PortsInUse(ProcTables, lo, hi)
	if err != nil {
		return nil
	}
	return &PortUsage{Used: u.Used, Total: u.Total, Percent: u.Percent()}
}

// Dialog is a dialog of the signalling service: its own numbers, by which it is ended, and its Call-ID and From-tag, by which it is asked for.
type Dialog struct {
	Entry, ID       int64
	CallID, FromTag string
}

// ListDialogs asks the signalling service for its dialogs: the brief listing with the Call-ID and the From-tag (`dlg.briefing cF`: none
// of the variables of the dialog that carry SDP). It is read from the control socket itself (internal/binrpc): the shipped tool stops at
// 128 KB, which is a few hundred to a thousand calls. What a Call-ID holds is not judged here: a force ends every call there is
// (CollectDialogs judges it, for the reaper).
func ListDialogs(rpc binrpc.RPC) ([]Dialog, error) {
	values, err := rpc("dlg.briefing", "cF")
	if err != nil {
		return nil, fmt.Errorf("sigstatus: the dialogs were not listed: %w", err)
	}
	if len(values) > maxDialogs {
		return nil, errors.New("sigstatus: too many dialogs")
	}
	out := make([]Dialog, 0, len(values))
	for _, v := range values {
		s, ok := v.(binrpc.Struct)
		d := Dialog{Entry: s.Int("h_entry"), ID: s.Int("h_id"), CallID: s.String("call-id"), FromTag: s.String("from_tag")}
		if !ok || d.ID == 0 {
			return nil, errors.New("sigstatus: the listing of the dialogs is not understood")
		}
		out = append(out, d)
	}
	return out, nil
}

// safeCallID says whether a Call-ID is printable ASCII without white space, at most maxCallID bytes.
func safeCallID(id string) bool {
	if id == "" || len(id) > maxCallID {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// DialogCount is how many dialogs the signalling service says it holds (active and early): `stats.get_statistics dialog:`.
func DialogCount(rpc binrpc.RPC) (int, error) {
	active, early, err := DialogCounts(rpc)
	return active + early, err
}

// DialogCounts is the same count in its two parts: the calls that were answered, and those being set up.
func DialogCounts(rpc binrpc.RPC) (active, early int, err error) {
	values, err := rpc("stats.get_statistics", "dialog:")
	if err != nil {
		return 0, 0, err
	}
	found := 0
	for _, v := range values {
		line, _ := v.(string)
		k, v, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok || (k != "dialog:active_dialogs" && k != "dialog:early_dialogs") {
			continue
		}
		c, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || c < 0 || c > maxDialogs {
			return 0, 0, errors.New("sigstatus: the count of dialogs is not a number")
		}
		if k == "dialog:active_dialogs" {
			active = c
		} else {
			early = c
		}
		found++
	}
	if found != 2 {
		return 0, 0, errors.New("sigstatus: the count of dialogs is not in the statistics")
	}
	return active, early, nil
}

// CallsLeft is how many calls a wait for the last one still has to wait for: the service's own count, or, when that is none, the dialogs it lists. A call that was
// sent on and has no answer yet is in no count, and is listed; so is one that has just ended, for some seconds.
func CallsLeft(rpc binrpc.RPC) (int, error) {
	n, err := DialogCount(rpc)
	if err != nil || n > 0 {
		return n, err
	}
	listed, err := ListDialogs(rpc)
	return len(listed), err
}

// CollectDialogs lists the Call-IDs of the dialogs. It fails, and gives no list, when it cannot, when a Call-ID is not one to trust (the
// listing decides which relay sessions are released), and when the list has fewer dialogs than the service says it
// had both before and after the listing was made (an incomplete listing is not the dialogs there are: an empty one says no call is up).
func CollectDialogs(rpc binrpc.RPC, now time.Time) (Dialogs, error) {
	before, err := DialogCount(rpc)
	if err != nil {
		return Dialogs{}, err
	}
	listed, err := ListDialogs(rpc)
	if err != nil {
		return Dialogs{}, err
	}
	active, early, err := DialogCounts(rpc)
	if err != nil {
		return Dialogs{}, err
	}
	after := active + early
	if floor := min(before, after); len(listed) < floor {
		return Dialogs{}, fmt.Errorf("sigstatus: the listing has %d dialogs and the service says it has at least %d", len(listed), floor)
	}
	ids := make([]string, len(listed))
	for i, d := range listed {
		if !safeCallID(d.CallID) {
			return Dialogs{}, errors.New("sigstatus: a dialog has a call id that is empty, too long or has a character that does not belong in one")
		}
		ids[i] = d.CallID
	}
	up := after
	return Dialogs{Version: 1, Time: now.UTC(), CallIDs: ids, Up: &up, Early: early}, nil
}

// RunningMaintenance asks the signalling service whether it is quiesced: the refusal it gives, or 0 (docs/MAINTENANCE.md).
func RunningMaintenance(run Run) (int, error) {
	b, err := run("kamcmd", "-s", kamailioCtl, "htable.dump", "maint")
	if err != nil {
		return 0, err
	}
	out := strings.TrimSpace(string(b))
	if out == "" {
		return 0, nil // an empty table
	}
	named := false
	for _, line := range strings.Split(out, "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(line), ": "); k {
		case "name":
			named = v == "code"
		case "value":
			if !named {
				continue
			}
			if n, err := strconv.Atoi(v); err == nil && n >= 400 && n < 600 {
				return n, nil
			}
			return 0, errors.New("sigstatus: the maintenance table does not hold a refusal")
		}
	}
	return 0, errors.New("sigstatus: the signalling service did not give the maintenance table")
}

func refused(b []byte) bool {
	return bytes.Contains(b, []byte("error: ")) && !bytes.Contains(b, []byte("\ttype: "))
}

// maxLongCalls is how many long calls the status names.
const maxLongCalls = 200

// textValues are the values of text of a dump of a table that are usable Call-IDs, sorted.
func textValues(b []byte) []string {
	out := []string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	value := ""
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ": ")
		switch {
		case !ok:
		case k == "name":
			value = ""
		case k == "value":
			value = v
		case k == "type" && v == "str" && safeCallID(value) && len(out) < maxLongCalls:
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

// KeepLongCalls leaves of the long calls those whose dialog is still listed (on a pair a node may not hear of the end of a call).
func (s *Status) KeepLongCalls(listed []string) {
	if s.LongCalls == nil {
		return
	}
	in := make(map[string]bool, len(listed))
	for _, id := range listed {
		in[id] = true
	}
	keep := []string{}
	for _, id := range *s.LongCalls {
		if in[id] {
			keep = append(keep, id)
		}
	}
	s.LongCalls = &keep
}

func table(run Run, name string) (map[string]int64, error) {
	b, err := run("kamcmd", "-s", kamailioCtl, "htable.dump", name)
	if err != nil {
		return nil, err
	}
	// kamcmd exits 0 when the server refused the command (a table that is not defined) and says so on its output
	if refused(b) {
		return nil, fmt.Errorf("sigstatus: the signalling service refused the dump of %s", name)
	}
	return ParseDump(b)
}

// Publish writes the status: a temporary file in the same directory, synced, renamed over the old one, mode 0644 (the management service
// reads it as another user).
func Publish(path string, st Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// PublishDialogs writes the listing of the dialogs the same way.
func PublishDialogs(path string, d Dialogs) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // a Call-ID full of < and > must not take six bytes for each (maxDialogsFile)
	if err := enc.Encode(d); err != nil {
		return err
	}
	if b.Len() > maxDialogsFile {
		return fmt.Errorf("sigstatus: the listing of the dialogs has %d bytes, more than its readers take: it is not published", b.Len())
	}
	return writeAtomic(path, b.Bytes())
}

// ReadDialogs reads the published listing with the checks Read makes: a plain file only its owner can write, of a sane size, of this version, not older
// than MaxDialogsAge (ErrStale) and not from the future.
func ReadDialogs(path string, now time.Time) (Dialogs, error) {
	var d Dialogs
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the helper's file, checked below
	if err != nil {
		return d, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return d, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxDialogsFile {
		return d, errors.New("sigstatus: the listing of the dialogs is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxDialogsFile+1))
	if err != nil {
		return d, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Dialogs{}, fmt.Errorf("sigstatus: the listing of the dialogs is damaged: %w", err)
	}
	if d.Version != 1 {
		return Dialogs{}, fmt.Errorf("sigstatus: the listing of the dialogs is of version %d", d.Version)
	}
	switch age := now.Sub(d.Time); {
	case age > MaxDialogsAge:
		return Dialogs{}, ErrStale
	case age < -time.Minute:
		return Dialogs{}, errors.New("sigstatus: the listing of the dialogs is from the future")
	}
	return d, nil
}

// writeAtomic writes a file readable by everyone: a temporary file in the same directory, synced, renamed over the old one.
func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// Read reads the published status. The file must be a regular file nobody but its owner can write, of a sane size and the version this build
// reads; a status older than MaxAge is ErrStale (the status itself is not returned), and one from the future is refused.
func Read(path string, now time.Time) (Status, error) {
	var st Status
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the helper's status file, checked below
	if err != nil {
		return st, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return st, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > 1<<20 {
		return st, errors.New("sigstatus: the status file is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return st, err
	}
	// A field this version does not know is not an error: the writer and the reader are upgraded one after the other, and a status that grew a field must not
	// freeze every alarm until the reader is restarted. What the reader needs is checked below.
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&st); err != nil {
		return Status{}, fmt.Errorf("sigstatus: the status file is damaged: %w", err)
	}
	if st.Version != 1 {
		return Status{}, fmt.Errorf("sigstatus: the status file is of version %d", st.Version)
	}
	if m := st.Shmem; m != nil && (m.Total <= 0 || m.Used < 0 || m.Used > m.Total || m.Percent < 0 || m.Percent > 100) {
		return Status{}, errors.New("sigstatus: the status file has a use of memory that makes no sense")
	}
	if p := st.Ports; p != nil && (p.Total <= 0 || p.Used < 0 || p.Used > p.Total || p.Percent < 0 || p.Percent > 100) {
		return Status{}, errors.New("sigstatus: the status file has a use of ports that makes no sense")
	}
	age := now.Sub(st.Time)
	switch {
	case age > MaxAge:
		return Status{}, ErrStale
	case age < -time.Minute:
		return Status{}, errors.New("sigstatus: the status file is from the future")
	}
	return st, nil
}
