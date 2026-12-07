// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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
		"systemctl show kamailio -p LoadState,ActiveState,NRestarts":  "LoadState=loaded\nActiveState=active\nNRestarts=2\n",
		"systemctl show rtpengine -p LoadState,ActiveState,NRestarts": "LoadState=loaded\nActiveState=active\nNRestarts=0\n",
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump stats": dumpStats,
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump tlsok": dumpTLS,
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
	cmds["systemctl show rtpengine -p LoadState,ActiveState,NRestarts"] = "LoadState=not-found\nActiveState=inactive\nNRestarts=0\n"
	cmds["systemctl show kamailio -p LoadState,ActiveState,NRestarts"] = "LoadState=loaded\nActiveState=failed\nNRestarts=9\n"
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

func TestOutputThatIsNotWhatItShouldBeIsNotTrusted(t *testing.T) {
	cmds := collectCmds()
	cmds["systemctl show kamailio -p LoadState,ActiveState,NRestarts"] = "ActiveState=active\nNRestarts=not a number\n"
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

const dlgList = `{
	h_entry: 12
	h_id: 3456
	ref: 2
	state: 4
	ruri: sip:911@192.0.2.10
	call-id: 6a9f1c2e@203.0.113.5
	from_uri: sip:alice@203.0.113.5
	from_tag: abc
	caller: {
		tag: abc
	}
}
{
	h_entry: 13
	h_id: 3457
	ref: 2
	state: 5
	call-id: 77aa@[2001:db8::5]
	from_tag: def
}
`

func TestTheCallIDsOfTheDialogsAreReadFromTheListing(t *testing.T) {
	if got, err := ParseDialogs([]byte("{\n\tcall-id: " + strings.Repeat("a", 1024) + "\n}\n")); err != nil || len(got) != 1 {
		t.Errorf("a call id of 1024 bytes, which the signalling service accepts: %v", err)
	}
	got, err := ParseDialogs([]byte(dlgList))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "6a9f1c2e@203.0.113.5" || got[1] != "77aa@[2001:db8::5]" {
		t.Fatalf("%q", got)
	}
	if got, err := ParseDialogs(nil); err != nil || len(got) != 0 {
		t.Errorf("no dialog is an empty list: %v %v", got, err)
	}
}

func TestADialogListingThatIsAnErrorOrHasAnUnsafeCallIDIsNotTrusted(t *testing.T) {
	for name, in := range map[string]string{
		"an error":                "error: 500 command dlg.list not found\n",
		"a call id with a space":  "{\n\tcall-id: a b\n}\n",
		"a call id that is empty": "{\n\tcall-id: \n}\n",
		"a control character":     "{\n\tcall-id: a\x01b\n}\n",
		"too long":                "{\n\tcall-id: " + strings.Repeat("a", 1100) + "\n}\n",
		"an error at the end":     "{\n\tcall-id: a\n}\nerror: 500 - reply too big\n",
	} {
		if _, err := ParseDialogs([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// not more than the table can hold
	var b strings.Builder
	for i := 0; i <= maxDialogs; i++ {
		b.WriteString("{\n\tcall-id: c" + strconv.Itoa(i) + "\n}\n")
	}
	if _, err := ParseDialogs([]byte(b.String())); err == nil {
		t.Error("more dialogs than the table holds were accepted")
	}
}

func TestTheDialogsAreCollectedWithTheTimeTheyWereRead(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	cmds := func(count string) map[string]string {
		return map[string]string{
			"kamcmd -s unix:/run/kamailio/kamailio_ctl dlg.briefing":                 dlgList,
			"kamcmd -s unix:/run/kamailio/kamailio_ctl stats.get_statistics dialog:": count,
		}
	}
	two := "dialog:active_dialogs = 2\ndialog:early_dialogs = 0\ndialog:expired_dialogs = 0\n"
	d, err := CollectDialogs(fakeRun(cmds(two), nil), now)
	if err != nil || len(d.CallIDs) != 2 || !d.Time.Equal(now) {
		t.Fatalf("%v %+v", err, d)
	}
	if _, err := CollectDialogs(fakeRun(nil, map[string]error{"kamcmd -s unix:/run/kamailio/kamailio_ctl dlg.briefing": errors.New("refused")}), now); err == nil {
		t.Error("a listing that failed gave a list")
	}
	// a listing with fewer dialogs than the service says it holds (cut short by the control socket) is not published
	if _, err := CollectDialogs(fakeRun(cmds("dialog:active_dialogs = 3\ndialog:early_dialogs = 1\n"), nil), now); err == nil {
		t.Error("a listing of 2 dialogs was taken for complete when the service holds 4")
	}
	// the count is not in the statistics: no listing
	if _, err := CollectDialogs(fakeRun(cmds("nothing"), nil), now); err == nil {
		t.Error("a listing was published without the count to check it against")
	}
	// dialogs that ended while the listing was made are fewer than the count before it, but not than the count after: that is a complete listing
	calls := 0
	run := func(name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		if strings.HasSuffix(key, "stats.get_statistics dialog:") {
			calls++
			if calls == 1 {
				return []byte("dialog:active_dialogs = 3\ndialog:early_dialogs = 0\n"), nil
			}
			return []byte("dialog:active_dialogs = 2\ndialog:early_dialogs = 0\n"), nil
		}
		return []byte(dlgList), nil
	}
	if _, err := CollectDialogs(run, now); err != nil {
		t.Errorf("a dialog that ended during the listing: %v", err)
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
func TestAnIdleServiceGivesAnEmptyFreshListing(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	const empty = "error: 400 - error at parameter 0: expected string type but end of packet encountered\n"
	cmds := func(count string) map[string]string {
		return map[string]string{
			"kamcmd -s unix:/run/kamailio/kamailio_ctl dlg.briefing":                 empty,
			"kamcmd -s unix:/run/kamailio/kamailio_ctl stats.get_statistics dialog:": count,
		}
	}
	d, err := CollectDialogs(fakeRun(cmds("dialog:active_dialogs = 0\ndialog:early_dialogs = 0\n"), nil), now)
	if err != nil || len(d.CallIDs) != 0 || !d.Time.Equal(now) {
		t.Fatalf("%v %+v", err, d)
	}
	if _, err := CollectDialogs(fakeRun(cmds("dialog:active_dialogs = 1\ndialog:early_dialogs = 0\n"), nil), now); err == nil {
		t.Error("the error was taken for an empty listing while the service holds a dialog")
	}
	other := map[string]string{
		"kamcmd -s unix:/run/kamailio/kamailio_ctl dlg.briefing":                 "error: 500 - reply too big\n",
		"kamcmd -s unix:/run/kamailio/kamailio_ctl stats.get_statistics dialog:": "dialog:active_dialogs = 0\ndialog:early_dialogs = 0\n",
	}
	if _, err := CollectDialogs(fakeRun(other, nil), now); err == nil {
		t.Error("another error was taken for an empty listing")
	}
}
