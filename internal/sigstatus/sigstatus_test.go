// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"os"
	"path/filepath"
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
