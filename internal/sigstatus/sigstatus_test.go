// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

const dumpStats = `{
	entry: 12
	size: 1
	slot: {
		{
			name: tls_gate_refused
			value: 3
			type: int
		}
	}
}
{
	entry: 40
	size: 2
	slot: {
		{
			name: emergency_refused_cap
			value: 2
			type: int
		}
		{
			name: some_text
			value: hello
			type: str
		}
	}
}
`

const dumpTLS = `{
	entry: 50
	size: 1
	slot: {
		{
			name: pbx|172.17.0.35:5072
			value: 1
			type: int
		}
	}
}
`

// fakeRun answers the commands the collector runs.
func fakeRun(answers map[string]string, errs map[string]error) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		if err := errs[key]; err != nil {
			return nil, err
		}
		a, ok := answers[key]
		if !ok {
			return nil, errors.New("unexpected command " + key)
		}
		return []byte(a), nil
	}
}

func TestACounterDumpIsParsedAndTextIsLeftOut(t *testing.T) {
	got, err := ParseDump([]byte(dumpStats))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["tls_gate_refused"] != 3 || got["emergency_refused_cap"] != 2 {
		t.Errorf("%v", got)
	}
	if _, err := ParseDump([]byte("name: " + strings.Repeat("x", 400) + "\nvalue: 1\ntype: int\n")); err == nil {
		t.Error("a name of any length was accepted")
	}
	if got, err := ParseDump(nil); err != nil || len(got) != 0 {
		t.Errorf("an empty table: %v %v", got, err)
	}
}

func collectCmds() map[string]string {
	return map[string]string{
		"systemctl show kamailio -p LoadState,ActiveState,SubState,NRestarts":  "LoadState=loaded\nActiveState=active\nNRestarts=2\n",
		"systemctl show rtpengine -p LoadState,ActiveState,SubState,NRestarts": "LoadState=loaded\nActiveState=active\nNRestarts=0\n",
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump stats":          dumpStats,
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump tlsok":          dumpTLS,
	}
}

// What the resolver found of the host names; a configuration without host names has no such file, and that is not the same as an empty one.
func TestTheHostNamesAreRead(t *testing.T) {
	was, wasCopy := DNSFile, DNSCopy
	defer func() { DNSFile, DNSCopy = was, wasCopy }()
	DNSFile, DNSCopy = filepath.Join(t.TempDir(), "addresses.json"), filepath.Join(t.TempDir(), "copy.json")
	if st := Collect(fakeRun(collectCmds(), nil), time.Now()); st.DNSKnown || st.DNS != nil {
		t.Errorf("%+v", st)
	}
	const file = `{"version":1,"done":1800000000,"names":{"ok.example":{"verdict":"answered","use":"192.0.2.1"},"silent.example":{"verdict":"silent","use":"192.0.2.1","send_end":1800600000,"from_end":1800080000},"gone.example":{"verdict":"gone","use":"","full":"gone.example.corp.example"},"odd.example":{"verdict":"gone","use":"","full":"odd.example.<b>"},"else.example":{"verdict":"gone","use":"","full":"other.example"}}}`
	if err := os.WriteFile(DNSFile, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	st := Collect(fakeRun(collectCmds(), nil), time.Now())
	want := map[string]DNSName{"ok.example": {State: DNSResolved}, "gone.example": {State: DNSNone, Gone: true, Full: "gone.example.corp.example"}, "odd.example": {State: DNSNone, Gone: true}, "else.example": {State: DNSNone, Gone: true},
		"silent.example": {State: DNSLastKnown, Use: "192.0.2.1", SendEnd: time.Unix(1800600000, 0).UTC(), FromEnd: time.Unix(1800080000, 0).UTC()}}
	if !st.DNSKnown || !reflect.DeepEqual(st.DNS, want) || st.DNSRun.Unix() != 1800000000 {
		t.Errorf("%+v", st)
	}
	// the disk cannot be written: the copy in memory is the newer one. A damaged entry takes nothing from the others. One name moved shortly before.
	const newer = `{"version":1,"seq":9,"done":1800000900,"unkept":1800000300,"names":{"bad.example":7,"ok.example":{"verdict":"silent","use":"192.0.2.2","addrs":[{"ip":"192.0.2.2","state":"in"},{"ip":"192.0.2.1","state":"moved"}],"old":{"ip":"192.0.2.1"},"old_end":1800600000},"long.example":{"verdict":"silent","use":"192.0.2.2","old":{"ip":"192.0.2.1"}}}}`
	if err := os.WriteFile(DNSCopy, []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	st = Collect(fakeRun(collectCmds(), nil), time.Now())
	want = map[string]DNSName{"ok.example": {State: DNSLastKnown, Addrs: []string{"192.0.2.2"}, Use: "192.0.2.2", Old: "192.0.2.1"},
		"long.example": {State: DNSLastKnown, Use: "192.0.2.2"}} // (it moved long ago)
	if !reflect.DeepEqual(st.DNS, want) || st.DNSRun.Unix() != 1800000900 || st.DNSUnkept.Unix() != 1800000300 {
		t.Errorf("%+v", st)
	}
}

func TestTheStatusIsCollectedFromTheServicesAndTheTables(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := Collect(fakeRun(collectCmds(), nil), now)
	if st.Version != 1 || !st.Time.Equal(now) {
		t.Fatalf("%+v", st)
	}
	if !st.Kamailio.Active || st.Kamailio.Restarts != 2 || !st.Relay.Present || !st.Relay.Active {
		t.Errorf("%+v %+v", st.Kamailio, st.Relay)
	}
	if st.Counters["tls_gate_refused"] != 3 || len(st.TLSOK) != 1 || st.TLSOK[0] != "pbx|172.17.0.35:5072" || !st.CountersOK || !st.TLSKnown {
		t.Errorf("%+v", st)
	}
}

func TestAServiceThatIsNotThereOrIsDownIsSaidSo(t *testing.T) {
	cmds := collectCmds()
	cmds["systemctl show rtpengine -p LoadState,ActiveState,SubState,NRestarts"] = "LoadState=not-found\nActiveState=inactive\nNRestarts=0\n"
	cmds["systemctl show kamailio -p LoadState,ActiveState,SubState,NRestarts"] = "LoadState=loaded\nActiveState=failed\nNRestarts=9\n"
	errs := map[string]error{
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump stats": errors.New("connection refused"),
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump tlsok": errors.New("connection refused"),
	}
	st := Collect(fakeRun(cmds, errs), time.Now())
	if st.Kamailio.Active || st.Kamailio.State != "failed" || st.Relay.Present {
		t.Errorf("%+v %+v", st.Kamailio, st.Relay)
	}
	if st.CountersOK || st.TLSKnown || st.Counters != nil || st.TLSOK != nil {
		t.Errorf("tables that could not be read are not empty ones: %+v", st)
	}
}

// Before a planned stop the service waits for calls, and takes and counts them all the time; at the end of its start as well.
func TestAServiceThatIsStoppingIsStillAsked(t *testing.T) {
	const ask = "systemctl show kamailio -p LoadState,ActiveState,SubState,NRestarts"
	for state, serves := range map[string]bool{"deactivating\nSubState=stop": true, "activating\nSubState=start-post": true, "activating\nSubState=auto-restart": false, "activating\nSubState=start-pre": false} {
		cmds := collectCmds()
		cmds[ask] = "LoadState=loaded\nActiveState=" + state + "\nNRestarts=0\n"
		if st := Collect(fakeRun(cmds, nil), time.Now()); st.Kamailio.Active || st.Kamailio.Changing != serves || st.Kamailio.Serves() != serves || st.CountersOK != serves {
			t.Errorf("%s: %+v, counters %v", state, st.Kamailio, st.CountersOK)
		}
	}
}

func TestOutputThatIsNotWhatItShouldBeIsNotTrusted(t *testing.T) {
	cmds := collectCmds()
	cmds["systemctl show kamailio -p LoadState,ActiveState,SubState,NRestarts"] = "ActiveState=active\nNRestarts=not a number\n"
	st := Collect(fakeRun(cmds, nil), time.Now())
	if st.Kamailio.Active {
		t.Errorf("a status with no LoadState or a bad count was taken for a running service: %+v", st.Kamailio)
	}
}

func TestThePublishedFileIsReadOnlyWhileFreshAndPlain(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "status.json")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := Collect(fakeRun(collectCmds(), nil), now)
	if err := Publish(p, st); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("%v %v", fi, err)
	}
	got, err := Read(p, now.Add(30*time.Second))
	if err != nil || got.Counters["tls_gate_refused"] != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := Read(p, now.Add(MaxAge+time.Second)); !errors.Is(err, ErrStale) {
		t.Errorf("a stale file: %v", err)
	}
	if _, err := Read(p, now.Add(-time.Hour)); err == nil {
		t.Error("a file from the future was read")
	}
	if _, err := Read(filepath.Join(dir, "none.json"), now); err == nil {
		t.Error("a missing file was read")
	}
	if err := os.WriteFile(p, []byte(`{"version":2}`), 0o644); err != nil { //nolint:gosec // a readable status file, as published
		t.Fatal(err)
	}
	if _, err := Read(p, now); err == nil {
		t.Error("another version was read")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(p, link); err == nil {
		if _, err := Read(link, now); err == nil {
			t.Error("a link was followed")
		}
	}
	// a file others can write is not trusted
	if err := Publish(p, st); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o666); err != nil { //nolint:gosec // the test makes a writable file on purpose
		t.Fatal(err)
	}
	if _, err := Read(p, now); err == nil {
		t.Error("a file others can write was read")
	}
}

// The two tables are read on their own: the table of TLS trunks exists only when one is configured, and a failure to read one says nothing of the other.
// kamcmd exits 0 when the server refuses a command: the table that is not defined is not an empty one.
func TestARefusalOnTheOutputIsAnErrorEvenWhenTheExitStatusIsZero(t *testing.T) {
	cmds := collectCmds()
	cmds["kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump tlsok"] = "error: 500 - No such htable\n"
	cmds["kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump stats"] = "error: 500 - No such htable\n"
	st := Collect(fakeRun(cmds, nil), time.Now())
	if st.CountersOK || st.TLSKnown {
		t.Errorf("%+v", st)
	}
}

func TestOneTableThatCannotBeReadDoesNotHideTheOther(t *testing.T) {
	errs := map[string]error{"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump tlsok": errors.New("no such htable")}
	st := Collect(fakeRun(collectCmds(), errs), time.Now())
	if !st.CountersOK || st.TLSKnown || st.Counters["tls_gate_refused"] != 3 {
		t.Errorf("%+v", st)
	}
	// the longest name a configuration can make is read
	long := "name: " + strings.Repeat("a", 32) + "|" + strings.Repeat("b", 253) + ":65535\nvalue: 1\ntype: int\n"
	if got, err := ParseDump([]byte(long)); err != nil || len(got) != 1 {
		t.Errorf("%v %v", got, err)
	}
}

// fakeRPC answers the two commands of a listing: the brief listing of these Call-IDs, and the statistics with these counts.
func fakeRPC(ids []string, active ...int) binrpc.RPC {
	n := 0
	return func(method string, args ...any) ([]any, error) {
		switch method {
		case "dlg.briefing":
			if len(args) != 1 || args[0] != "cF" {
				return nil, errors.New("only the Call-IDs and the From-tags are asked for")
			}
			var out []any
			for i, id := range ids {
				out = append(out, binrpc.Struct{{Name: "h_entry", Value: int64(i)}, {Name: "h_id", Value: int64(100 + i)}, {Name: "call-id", Value: id}, {Name: "from_tag", Value: "t" + strconv.Itoa(i)}})
			}
			return out, nil
		case "stats.get_statistics":
			count := active[min(n, len(active)-1)]
			n++
			return []any{"dialog:active_dialogs = " + strconv.Itoa(count), "dialog:early_dialogs = 0", "dialog:expired_dialogs = 0"}, nil
		}
		return nil, &binrpc.Fault{Code: 500, Reason: "no such command"}
	}
}

func TestTheDialogsAreListedWithTheirNumbers(t *testing.T) {
	long := strings.Repeat("a", 1024) // which the signalling service accepts
	got, err := ListDialogs(fakeRPC([]string{"6a9f1c2e@203.0.113.5", "77aa@[2001:db8::5]", long}, 3))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1] != (Dialog{Entry: 1, ID: 101, CallID: "77aa@[2001:db8::5]", FromTag: "t1"}) || got[2].CallID != long {
		t.Fatalf("%+v", got)
	}
}

// Thousands of calls: more than the shipped control tool can read.
func TestManyThousandsOfDialogsAreCollected(t *testing.T) {
	ids := make([]string, 20000)
	for i := range ids {
		ids[i] = "call-" + strconv.Itoa(i) + "@203.0.113.5"
	}
	d, err := CollectDialogs(fakeRPC(ids, len(ids)), time.Now())
	if err != nil || len(d.CallIDs) != len(ids) {
		t.Fatalf("%v %d", err, len(d.CallIDs))
	}
}

func TestADialogListingThatIsNotWellFormedOrHasAnUnsafeCallIDIsNotTrusted(t *testing.T) {
	for name, id := range map[string]string{"a space": "a b", "empty": "", "a control character": "a\x01b", "too long": strings.Repeat("a", 1100)} {
		if _, err := CollectDialogs(fakeRPC([]string{id}, 1), time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, reply := range map[string]any{"a text": "x", "no numbers": binrpc.Struct{{Name: "call-id", Value: "a"}}} {
		if _, err := ListDialogs(func(string, ...any) ([]any, error) { return []any{reply}, nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// not more than the table can hold
	if _, err := ListDialogs(fakeRPC(make([]string, maxDialogs+1), 1)); err == nil {
		t.Error("more dialogs than the table holds were accepted")
	}
}

func TestTheDialogsAreCollectedWithTheTimeTheyWereRead(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	two := []string{"a@x", "b@x"}
	d, err := CollectDialogs(fakeRPC(two, 2), now)
	if err != nil || len(d.CallIDs) != 2 || !d.Time.Equal(now) {
		t.Fatalf("%v %+v", err, d)
	}
	if d, err := CollectDialogs(fakeRPC(nil, 0), now); err != nil || len(d.CallIDs) != 0 {
		t.Errorf("no call is an empty list: %v %v", d.CallIDs, err)
	}
	if _, err := CollectDialogs(func(string, ...any) ([]any, error) { return nil, errors.New("refused") }, now); err == nil {
		t.Error("a listing that failed gave a list")
	}
	// a listing with fewer dialogs than the service says it holds is not published
	if _, err := CollectDialogs(fakeRPC(two, 4), now); err == nil {
		t.Error("a listing of 2 dialogs was taken for complete when the service holds 4")
	}
	// dialogs that ended while the listing was made are fewer than the count before it, but not than the count after: that is complete
	if _, err := CollectDialogs(fakeRPC(two, 3, 2), now); err != nil {
		t.Errorf("a dialog that ended during the listing: %v", err)
	}
	// the count is not in the statistics: no listing
	if _, err := CollectDialogs(func(string, ...any) ([]any, error) { return nil, nil }, now); err == nil {
		t.Error("a listing was published without the count to check it against")
	}
}

func TestPublishedDialogsAreReadBackWhileFreshAndAStaleOrWritableFileIsNot(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "dialogs.json")
	if err := PublishDialogs(path, Dialogs{Version: 1, Time: now, CallIDs: []string{"a", "b"}}); err != nil {
		t.Fatal(err)
	}
	d, err := ReadDialogs(path, now.Add(30*time.Second))
	if err != nil || len(d.CallIDs) != 2 {
		t.Fatalf("%v %+v", err, d)
	}
	if _, err := ReadDialogs(path, now.Add(5*time.Minute)); !errors.Is(err, ErrStale) {
		t.Errorf("a listing five minutes old: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // a test: a file others can write
		t.Fatal(err)
	}
	if _, err := ReadDialogs(path, now); err == nil {
		t.Error("a listing that others can write was trusted")
	}
}

func TestThePortsInUseArePublishedWithTheStatus(t *testing.T) {
	dir := t.TempDir()
	tab := filepath.Join(dir, "udp")
	if err := os.WriteFile(tab, []byte("  sl  local_address rem_address\n 1: 0100007F:753C 00000000:0000 07\n 2: 0100007F:753D 00000000:0000 07\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "rtpengine.conf")
	if err := os.WriteFile(conf, []byte("[rtpengine]\nport-min = 30000\nport-max = 30099\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old4, old6, oldConf := ProcTables, RelayConf, RelayConf
	ProcTables, RelayConf = []string{tab}, conf
	defer func() { ProcTables, RelayConf = old4, oldConf; _ = old6 }()
	st := Collect(fakeRun(collectCmds(), nil), time.Now())
	if st.Ports == nil || st.Ports.Used != 2 || st.Ports.Total != 100 || st.Ports.Percent != 2 {
		t.Fatalf("%+v", st.Ports)
	}
	// a relay that is not on this host, or tables that cannot be read, are unknown and not zero
	ProcTables = []string{filepath.Join(dir, "missing")}
	if st := Collect(fakeRun(collectCmds(), nil), time.Now()); st.Ports != nil {
		t.Errorf("unknown ports shown as %+v", st.Ports)
	}
}

func TestAPortUsageIsNotReportedForARelayThatIsNotOnThisHost(t *testing.T) {
	dir := t.TempDir()
	tab := filepath.Join(dir, "udp")
	conf := filepath.Join(dir, "rtpengine.conf")
	_ = os.WriteFile(tab, []byte("  sl  local_address\n 1: 0100007F:753C 00000000:0000 07\n"), 0o600)
	_ = os.WriteFile(conf, []byte("[rtpengine]\nport-min = 30000\nport-max = 30099\n"), 0o600)
	oldT, oldC := ProcTables, RelayConf
	ProcTables, RelayConf = []string{tab}, conf
	defer func() { ProcTables, RelayConf = oldT, oldC }()
	cmds := collectCmds()
	for k := range cmds {
		if strings.Contains(k, "show rtpengine") {
			cmds[k] = "LoadState=not-found\nActiveState=inactive\nNRestarts=0\n"
		}
	}
	if st := Collect(fakeRun(cmds, nil), time.Now()); st.Ports != nil {
		t.Errorf("the ports of the package's configuration, for a relay that is not here: %+v", st.Ports)
	}
}

func TestTheSharedMemoryOfTheSignallingServiceIsReadFromItsStatistics(t *testing.T) {
	cmds := collectCmds()
	cmds["kamcmd -s unix:/run/kamailio/kamailio_ctl stats.get_statistics shmem:"] = "shmem:total_size = 1073741824\nshmem:used_size = 100\nshmem:real_used_size = 912261120\nshmem:max_used_size = 1000000000\nshmem:free_size = 161480704\n"
	st := Collect(fakeRun(cmds, nil), time.Now())
	if st.Shmem == nil || st.Shmem.Percent != 84 || st.Shmem.Used != 912261120 || st.Shmem.Total != 1073741824 {
		t.Fatalf("%+v", st.Shmem)
	}
	// nothing is assumed of what cannot be read, or of numbers that make no sense
	if st := Collect(fakeRun(collectCmds(), nil), time.Now()); st.Shmem != nil {
		t.Errorf("%+v", st.Shmem)
	}
	cmds["kamcmd -s unix:/run/kamailio/kamailio_ctl stats.get_statistics shmem:"] = "shmem:total_size = 0\nshmem:real_used_size = 5\n"
	if st := Collect(fakeRun(cmds, nil), time.Now()); st.Shmem != nil {
		t.Errorf("%+v", st.Shmem)
	}
	cmds["kamcmd -s unix:/run/kamailio/kamailio_ctl stats.get_statistics shmem:"] = "shmem:total_size = 100\nshmem:real_used_size = 500\n"
	if st := Collect(fakeRun(cmds, nil), time.Now()); st.Shmem != nil {
		t.Errorf("used more than the total is not a reading: %+v", st.Shmem)
	}
}

func TestShmemParsingRefusesWhatIsNotAReading(t *testing.T) {
	good := "shmem:total_size = 1000\nshmem:real_used_size = 250\n"
	for name, c := range map[string]struct {
		in   string
		want int // percent, -1 for nil
	}{
		"plain":           {good, 25},
		"crlf":            {"shmem:total_size = 1000\r\nshmem:real_used_size = 1000\r\n", 100},
		"empty":           {"", -1},
		"negative":        {"shmem:total_size = 1000\nshmem:real_used_size = -1\n", -1},
		"not a number":    {"shmem:total_size = lots\nshmem:real_used_size = 1\n", -1},
		"used is missing": {"shmem:total_size = 1000\n", -1},
		"no spaces":       {"shmem:total_size=1000\nshmem:real_used_size=1\n", -1},
		"at the bound":    {"shmem:total_size = 1125899906842624\nshmem:real_used_size = 1125899906842624\n", 100},
		"over the bound":  {"shmem:total_size = 1125899906842625\nshmem:real_used_size = 1\n", -1},
		"a figure twice":  {good + "shmem:real_used_size = 1\n", -1},
		"total twice":     {good + "shmem:total_size = 5000\n", -1},
	} {
		got := ParseShmem([]byte(c.in))
		if (c.want < 0) != (got == nil) || (got != nil && got.Percent != c.want) {
			t.Errorf("%s: %+v, want %d", name, got, c.want)
		}
	}
}

func TestAStatusWithAFieldThisVersionDoesNotKnowIsReadAndNonsenseUsesAreNot(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	write := func(extra string) string {
		p := filepath.Join(dir, "s"+strconv.Itoa(len(extra))+".json")
		body := `{"version":1,"time":"` + now.Format(time.RFC3339) + `","kamailio":{"present":true,"active":true},"relay":{}` + extra + `}`
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // a test file
			t.Fatal(err)
		}
		return p
	}
	if _, err := Read(write(`,"a_field_of_a_later_version":{"x":1}`), now); err != nil {
		t.Errorf("a newer writer freezes the reader: %v", err)
	}
	if st, err := Read(write(`,"shmem":{"used":5,"total":10,"percent":50}`), now); err != nil || st.Shmem == nil {
		t.Errorf("%v %+v", err, st.Shmem)
	}
	for _, bad := range []string{`,"shmem":{"used":5,"total":10,"percent":-5}`, `,"shmem":{"used":5,"total":10,"percent":500}`, `,"shmem":{"used":50,"total":10,"percent":50}`, `,"shmem":{"used":0,"total":0,"percent":0}`, `,"ports":{"used":1,"total":10,"percent":-1}`} {
		if _, err := Read(write(bad), now); err == nil {
			t.Errorf("read: %s", bad)
		}
	}
}

// Kamailio 6.1 answers the brief listing of no dialogs with an error instead of an empty list (seen on the lab pair, 2026-12-06): that is an empty listing
// when the service's own count says none before and after, and still a refusal when it says some.

// The dialog list holds the dialogs that were ended and are not yet removed (about 10 seconds with a few calls a second): they are no calls
// that are up, and the count the dashboard and the quiesce show is the service's own count of active and early dialogs.
func TestTheCallsUpAreTheServicesOwnCountAndNotTheListedEndedDialogs(t *testing.T) {
	five := []string{"a@x", "b@x", "c@x", "d@x", "e@x"}
	d, err := CollectDialogs(fakeRPC(five, 2), time.Now()) // 2 up, 3 ended and listed
	if err != nil {
		t.Fatal(err)
	}
	if len(d.CallIDs) != 5 {
		t.Errorf("the ended dialogs still keep their relay sessions until they are gone: %d listed", len(d.CallIDs))
	}
	if d.Up == nil || *d.Up != 2 {
		t.Fatalf("calls up = %v, the service says 2", d.Up)
	}
	// a file of an older version has no count: the reader then has none (the reader counts the list)
	b := []byte(`{"version":1,"time":"2026-12-03T12:00:00Z","call_ids":["a@x"]}`)
	var old Dialogs
	if err := json.Unmarshal(b, &old); err != nil || old.Up != nil {
		t.Errorf("%v %v", err, old.Up)
	}
}

// CallsLeft is what a wait for the last call may believe: a call that was sent to a trunk and has no answer yet is listed, and is in neither count of the service.
func TestTheCallsLeftHaveTheOnesBeingSetUp(t *testing.T) {
	for name, c := range map[string]struct {
		listed []string
		count  int
		want   int
	}{
		"none":                       {nil, 0, 0},
		"calls up":                   {[]string{"a@x", "b@x"}, 2, 2},
		"one being set up":           {[]string{"a@x"}, 0, 1},
		"calls up that are not read": {nil, 3, 3},
	} {
		if n, err := CallsLeft(fakeRPC(c.listed, c.count)); err != nil || n != c.want {
			t.Errorf("%s: %d %v, want %d", name, n, err, c.want)
		}
	}
	noList := func(method string, args ...any) ([]any, error) {
		if method == "dlg.briefing" {
			return nil, errors.New("no list")
		}
		return fakeRPC(nil, 0)(method, args...)
	}
	if n, err := CallsLeft(noList); err == nil {
		t.Errorf("a listing that failed was taken for no call: %d", n)
	}
}

// The calls that have been up longer than max_call_seconds are read from the table longc: their Call-IDs (values of text), and only those of them that are still listed.
func TestTheLongCallsAreReadFromTheirTable(t *testing.T) {
	dump := "{\n\tentry: 3\n\tsize: 2\n\tslot: {\n\t\t{\n\t\t\tname: k1\n\t\t\tvalue: a@198.51.100.1\n\t\t\ttype: str\n\t\t}\n\t\t{\n\t\t\tname: k2\n\t\t\tvalue: gone@198.51.100.1\n\t\t\ttype: str\n\t\t}\n\t\t{\n\t\t\tname: k3\n\t\t\tvalue: bad\u0001id\n\t\t\ttype: str\n\t\t}\n\t}\n}\n"
	st := Collect(fakeRun(map[string]string{
		"systemctl show kamailio -p LoadState,ActiveState,SubState,NRestarts": "LoadState=loaded\nActiveState=active\nNRestarts=0\n",
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump longc":         dump,
	}, nil), time.Now())
	if st.LongCalls == nil || len(*st.LongCalls) != 2 {
		t.Fatalf("%+v", st.LongCalls)
	}
	st.KeepLongCalls([]string{"a@198.51.100.1", "other"})
	if len(*st.LongCalls) != 1 || (*st.LongCalls)[0] != "a@198.51.100.1" {
		t.Errorf("%q", *st.LongCalls)
	}
}

// The calls for a person to read: every listed dialog, with what the table live holds of the answered ones. What is in the table and no dialog is left out, and a
// value that does not parse gives no more than the Call-ID.
func TestTheCallsAreListedWithTheirAgeAndTrunk(t *testing.T) {
	entry := func(v string) string { return "\t\t{\n\t\t\tname: k\n\t\t\tvalue: " + v + "\n\t\t\ttype: str\n\t\t}\n" }
	dump := "{\n\tslot: {\n" + entry("1700000000|carrier-a|a@198.51.100.1") + entry("1700000100|<null>|b@h|with|bars") + entry("1700000000|carrier-a|gone@h") + entry("nonsense") + "\t}\n}\n"
	run := fakeRun(map[string]string{"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump live": dump}, nil)
	got := Calls(run, []string{"a@198.51.100.1", "b@h|with|bars", "ringing@h", "a@198.51.100.1"})
	want := []Call{
		{CallID: "a@198.51.100.1", Trunk: "carrier-a", Answered: time.Unix(1700000000, 0).UTC()},
		{CallID: "b@h|with|bars", Answered: time.Unix(1700000100, 0).UTC()},
		{CallID: "ringing@h"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	// a table that cannot be read still lists the calls
	if got := Calls(fakeRun(nil, nil), []string{"x@h"}); len(got) != 1 || got[0].CallID != "x@h" {
		t.Errorf("%+v", got)
	}
}
