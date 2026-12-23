// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

func TestTheAlarmsOfTheSNMPAgent(t *testing.T) {
	for _, id := range append(slices.Clone(snmpIDs), "snmp.setup.failed") {
		if d, ok := alarm.Lookup(id); !ok || d.Severity != alarm.Minor && d.Severity != alarm.Warning {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
	}
	var r snmpRun
	look := func(after time.Duration, st snmpagent.Status) []string {
		c, managed := r.conditions(tc0.Add(after), st, nil)
		if !slices.Equal(managed, snmpIDs) {
			t.Fatal(managed)
		}
		return keys(c)
	}
	if got := look(0, snmpagent.Status{Boots: 1, BadAuth: 500}); len(got) != 0 {
		t.Error("what was counted before the first look is raised", got)
	}
	if got := look(30*time.Second, snmpagent.Status{Boots: 1, BadAuth: 504}); len(got) != 0 {
		t.Error("a mistyped password is an alarm", got)
	}
	if got := look(time.Minute, snmpagent.Status{Boots: 1, BadAuth: 509}); !slices.Equal(got, []string{"snmp.auth.failed"}) {
		t.Error(got)
	}
	if got := look(32*time.Minute, snmpagent.Status{Boots: 2, BadAuth: 1, Failed: []string{"10.0.0.5: cannot assign requested address"}, MissingUsers: []string{"nms"}}); !slices.Equal(got, []string{"snmp.address.unavailable", "snmp.users.missing"}) {
		t.Error(got)
	}
	c, managed := r.conditions(tc0, snmpagent.Status{}, errors.New("gone"))
	if !slices.Equal(keys(c), []string{"snmp.status.unknown"}) || !slices.Equal(managed, []string{"snmp.status.unknown"}) {
		t.Errorf("%v %v", keys(c), managed)
	}
	if got := snmpPlain("a\x1b[31m"); strings.Contains(got, "\x1b") {
		t.Errorf("%q", got)
	}
}

func snmpDeps(at time.Time) func(*Deps) {
	early := 1
	sig := sigstatus.Status{Time: at, Kamailio: sigstatus.Service{Present: true, Active: true}, Maintenance: new(int), Dialogs: &sigstatus.DialogsInfo{Time: at, Count: 7, Early: &early}, CountersOK: true,
		Counters: map[string]int64{callAttempts: 99}, KamailioSince: at.Add(-time.Hour), TLSKnown: true, TLSOK: []string{"t-tls|192.0.2.1:5061"}, CappedCalls: []int{3, 4},
		Addresses:  map[string]bool{"sip:a": true, "sip:b": false, "sip:c": false, "sip:d": false, "sip:e": true, "sip:f": true},
		CertsKnown: true, Certs: []sigstatus.CertInfo{{File: "/etc/osbc/tls/ca.pem", Role: "ca", NotAfter: at}, {File: "/etc/osbc/tls/ca.pem", Role: "ca", NotAfter: at.Add(time.Hour)}, {File: "/etc/osbc/tls/sbc.pem", Role: "certificate"}}}
	return func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) { return sig, nil }
		d.SNMP = func() (snmpagent.Status, bool, error) {
			return snmpagent.Status{Listening: []string{"10.0.0.5"}, Answered: 12, BadAuth: 3}, true, nil
		}
		d.SNMPTrunks = func() []SNMPTrunk {
			return []SNMPTrunk{{Name: "z-up", Addresses: []string{"sip:e", "sip:f"}, Capped: true}, {Name: "plain", Capped: true}, {Name: "half", Addresses: []string{"sip:a", "sip:b"}}, {Name: "gone", Addresses: []string{"sip:c", "sip:d"}},
				{Name: "t-tls", TLS: true}, {Name: "t-bad", TLS: true}, {Name: "new", Addresses: []string{"sip:x", "sip:y"}}}
		}
		d.HA = func() ([]alarm.Condition, bool, error) { return nil, true, nil }
		d.Role = func() (string, bool, error) { return "standby", true, nil }
		d.HAInfo = func() HAInfo {
			return HAInfo{Configured: true, Role: "standby", Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: "active", Paths: []ha.PairPath{{Name: "link", Up: true}, {Name: "second"}}}}}
		}
		d.License = func() LicenseStatus { return LicenseStatus{State: "active", MaxSessions: 50, Unlimited: true} }
		d.SIPREC = func() (siprec.ServiceStatus, bool, error) { return siprec.ServiceStatus{}, true, errors.New("old") }
		d.ServedCert = tls.Certificate{}
	}
}

func TestTheStateForTheAgent(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) { snmpDeps(d.Now())(d) })
	s := h.srv.snmpSnapshot()
	if s.Product != "test" || !s.Paired || s.Role != "standby" || s.PeerRole != "active" || s.PeerState != "degraded" || s.TakingCalls != "yes" || *s.Calls != 7 || *s.CallsEarly != 1 || *s.Attempts != 99 || !s.AttemptsSince.Equal(h.clk.now().Add(-time.Hour)) || s.License.MaxCalls != 0 {
		t.Errorf("%+v", s)
	}
	var trunks []string
	for _, x := range s.Trunks {
		c := "-"
		if x.Calls != nil {
			c = fmt.Sprint(*x.Calls)
		}
		trunks = append(trunks, fmt.Sprintf("%s %s %s %v", x.Name, x.State, c, x.LastAnswer.IsZero()))
	}
	if want := []string{"gone down - true", "half partly - false", "new unknown - true", "plain not_checked 3 true", "t-bad down - true", "t-tls up - false", "z-up up 4 false"}; !slices.Equal(trunks, want) {
		t.Errorf("%q", trunks)
	}
	if want := []snmpagent.Service{{Number: snmpagent.ServiceSignalling, State: "up"}, {Number: snmpagent.ServiceManagement, State: "up"}, {Number: snmpagent.ServicePair, State: "up"}, {Number: snmpagent.ServiceRecording, State: "unknown"}}; !slices.Equal(s.Services, want) {
		t.Errorf("%+v", s.Services)
	}
	if len(s.Certificates) != 3 || s.Certificates[0].Name != "ca.pem" || s.Certificates[1].Name != "ca.pem (2)" || s.Certificates[2].Use != "signalling" {
		t.Errorf("%+v", s.Certificates)
	}
	// what is not known now is not made up, and the time of the last answer stays
	h.srv.deps.Signalling = func() (sigstatus.Status, error) { return sigstatus.Status{}, errors.New("old") }
	s = h.srv.snmpSnapshot()
	if s.Calls != nil || s.CallsEarly != nil || s.Attempts != nil || s.TakingCalls != "unknown" || s.Trunks[1].State != "unknown" || s.Trunks[1].LastAnswer.IsZero() || s.Trunks[3].Calls != nil {
		t.Errorf("%+v", s)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := h.srv.PublishSNMP(path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("%v %v", fi, err)
	}
	if _, err := snmpagent.ReadSnapshot(path); err != nil {
		t.Error(err)
	}
}

// A count of another configuration is not taken for this one's.
func TestTheCallsOfTheTrunksNeedTheSameTrunks(t *testing.T) {
	s := &Server{}
	sig := &sigstatus.Status{CappedCalls: []int{3}}
	got := s.snmpTrunks([]SNMPTrunk{{Name: "a", Capped: true}, {Name: "b", Capped: true}}, sig, tc0)
	if got[0].Calls != nil || got[1].Calls != nil {
		t.Errorf("%+v", got)
	}
}

func TestTheAlarmsForTheAgentHaveNoDetails(t *testing.T) {
	var in []alarm.Alarm
	for i := range 150 {
		in = append(in, alarm.Alarm{Seq: uint64(i + 1), ID: "trunk.tls", Key: "k", Severity: alarm.Major, Title: "T", Detail: "192.0.2.99 secret"}) //nolint:gosec // small
	}
	in = append(in, alarm.Alarm{Seq: 900, Severity: alarm.Critical, Acked: true})
	a := snmpAlarms(in)
	if a.Major != 150 || a.Critical != 1 || a.Unacknowledged != 150 || len(a.Active) != snmpagent.MaxAlarmRows || a.Active[0].Seq != 900 || a.Active[1].Seq != 150 {
		t.Errorf("%d %d %d %d", a.Major, a.Critical, a.Unacknowledged, len(a.Active))
	}
	if strings.Contains(fmt.Sprintf("%+v", a), "192.0.2.99") {
		t.Error("the details are there")
	}
	if a.Active[1].Key != "k" {
		t.Errorf("%+v", a.Active[1])
	}
	// the key of an alarm about the users names an administrator, which is half of what somebody needs to log in
	a = snmpAlarms([]alarm.Alarm{{Seq: 2, ID: "auth.users.changed", Key: "alice", Severity: alarm.Info}, {Seq: 1, ID: "authority", Key: "k", Severity: alarm.Info}})
	if a.Active[0].ID != "auth.users.changed" || a.Active[0].Key != "" || a.Active[1].Key != "k" {
		t.Errorf("%+v", a.Active)
	}
}

func TestTheMetricsOfTheAgent(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) { snmpDeps(d.Now())(d) })
	got := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	for _, want := range []string{"\nosbc_snmp_up 1\n", "\nosbc_snmp_addresses 1\n", `osbc_snmp_messages_total{result="answered"} 12`, `osbc_snmp_messages_total{result="bad_auth"} 3`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q", want)
		}
	}
}

// takeRig is the API with an agent whose set-up the test decides.
type takeRig struct {
	h        *harness
	applies  atomic.Int32
	answer   func() (bool, error)
	on       bool
	revision string
}

func newTakeRig(t *testing.T) *takeRig {
	h, _ := filesHarness(t)
	r := &takeRig{h: h, on: true, revision: "1", answer: func() (bool, error) { return true, nil }}
	h.srv.deps.SNMPApply = func() (bool, error) { r.applies.Add(1); return r.answer() }
	h.srv.deps.SNMPRevision = func() string { return r.revision }
	h.srv.deps.SNMP = func() (snmpagent.Status, bool, error) { return snmpagent.Status{}, r.on, nil }
	h.srv.deps.FileInUse = func(p string) bool { return p == "/etc/osbc-snmp-keys/used.secret" }
	return r
}

// look moves the clock and looks at the alarms, and gives the attempts that were made for it and the alarm of the set-up.
func (r *takeRig) look(after time.Duration) (int, string) {
	r.h.clk.advance(after)
	before := r.applies.Load()
	r.h.srv.snmpConditions()
	r.h.srv.bg.Wait()
	conds, managed := r.h.srv.snmpTake.conditions()
	if !slices.Equal(managed, []string{"snmp.setup.failed"}) {
		return -1, "not managed"
	}
	said := ""
	for _, c := range conds {
		said = c.Detail
	}
	return int(r.applies.Load() - before), said
}

func (r *takeRig) want(t *testing.T, what string, after time.Duration, attempts int) {
	t.Helper()
	if n, _ := r.look(after); n != attempts {
		t.Errorf("%s: %d attempts, want %d", what, n, attempts)
	}
}

func (r *takeRig) put(t *testing.T, name string) {
	t.Helper()
	if a := r.h.do("PUT", "/v1/files/snmp/"+name, r.h.login("alice"), FilePut{Content: "cGFzc3dvcmQgbnVtYmVyIDE="}); a.status != 200 {
		t.Fatalf("%d %s", a.status, a.body)
	}
}

// A password file that comes after the commit is taken by itself, once, a little after the last upload; and whatever was missed while this service was not running.
func TestAnUploadedPasswordFileIsTaken(t *testing.T) {
	r := newTakeRig(t)
	r.want(t, "the first look", 0, 1)
	r.want(t, "nothing new", time.Minute, 0)
	r.put(t, "other.secret")
	r.want(t, "a file nothing names", time.Minute, 0)
	r.put(t, "used.secret")
	r.want(t, "the second file may still come", snmpFilesWait-time.Second, 0)
	r.put(t, "used.secret")
	r.want(t, "it waits for the last one", snmpFilesWait-time.Second, 0)
	r.want(t, "the file", time.Second, 1)
	r.want(t, "it is taken", time.Hour, 0)
	r.revision = "2" // a commit whose set-up may have failed
	r.want(t, "another configuration", 30*time.Second, 1)
	r.on, r.revision = false, "3"
	r.want(t, "the section is gone: the agent must stop", 30*time.Second, 1)
	r.revision = "4"
	r.want(t, "there is no agent", 30*time.Second, 0)
}

func TestWithoutAnAgentNothingIsSetUp(t *testing.T) {
	r := newTakeRig(t)
	r.on = false
	r.want(t, "no agent", 0, 0)
	r.h.srv.deps.SNMPApply, r.on = nil, true
	r.want(t, "no way to do it", time.Minute, 0)
}

// While a commit waits for its confirmation, or the store is busy, nothing can be done: that is no attempt, and it may take hours.
func TestAPasswordWaitsAsLongAsACommitIsInTheWay(t *testing.T) {
	r := newTakeRig(t)
	r.answer = func() (bool, error) { return false, nil }
	for range 100 {
		if n, said := r.look(30 * time.Second); n != 1 || said != "" {
			t.Fatalf("%d attempts, %q", n, said)
		}
	}
	r.answer = func() (bool, error) { return true, nil }
	r.want(t, "the commit is confirmed", 30*time.Second, 1)
	r.want(t, "it is taken", 30*time.Second, 0)
}

// A set-up that fails is made again, less and less often and without an end; the third failure in a row raises the alarm, which ends when one succeeds.
func TestAFailedSetUpIsMadeAgainAndRaisesAnAlarm(t *testing.T) {
	r := newTakeRig(t)
	r.answer = func() (bool, error) { return false, errors.New("it does not start \x1b[31m") }
	if n, said := r.look(0); n != 1 || said != "" {
		t.Fatalf("%d %q", n, said)
	}
	wait := snmpRetryEvery
	for i := 2; i < 20; i++ {
		if n, _ := r.look(wait - time.Second); n != 0 {
			t.Fatalf("attempt %d came early", i)
		}
		n, said := r.look(time.Second)
		if n != 1 || (said != "") != (i >= snmpSetupMany) || strings.Contains(said, "\x1b") {
			t.Fatalf("attempt %d: %d %q", i, n, said)
		}
		wait = min(2*wait, snmpRetryMax)
	}
	if wait != snmpRetryMax {
		t.Error("the pause does not get longer")
	}
	r.put(t, "used.secret") // whoever uploads a file does not wait for the pause
	r.answer = func() (bool, error) { return true, nil }
	if n, said := r.look(snmpFilesWait); n != 1 || said != "" {
		t.Errorf("%d %q", n, said)
	}
	r.answer = func() (bool, error) { return false, errors.New("no") }
	r.revision = "2"
	if n, said := r.look(time.Minute); n != 1 || said != "" {
		t.Errorf("the failures are not counted anew: %d %q", n, said)
	}
}

// A commit in the way between two failures neither hides them nor counts.
func TestTheFailuresAreCountedAcrossACommitInTheWay(t *testing.T) {
	r := newTakeRig(t)
	bad := func() (bool, error) { return false, errors.New("no") }
	said := ""
	for i, a := range []func() (bool, error){bad, bad, func() (bool, error) { return false, nil }, bad} {
		r.answer = a
		n := 0
		if n, said = r.look(time.Hour); n != 1 || (said != "") != (i == 3) {
			t.Fatalf("%d: %d %q", i, n, said)
		}
	}
	if want := "the SNMPv3 agent is not set up with what this SBC runs: no"; said != want {
		t.Errorf("%q", said)
	}
}

// A file that is uploaded while an attempt is running may have come too late for it.
func TestAnUploadDuringAnAttemptIsTakenByTheNextOne(t *testing.T) {
	r := newTakeRig(t)
	in, out := make(chan struct{}), make(chan struct{})
	r.answer = func() (bool, error) { close(in); <-out; return true, nil }
	r.h.srv.snmpConditions()
	<-in
	r.h.clk.advance(time.Minute)
	r.h.srv.snmpConditions() // one attempt at a time
	r.put(t, "used.secret")
	close(out)
	r.h.srv.bg.Wait()
	if n := r.applies.Load(); n != 1 {
		t.Fatalf("%d attempts at once", n)
	}
	r.answer = func() (bool, error) { return true, nil }
	r.want(t, "the file that came meanwhile", snmpFilesWait, 1)
	r.want(t, "it is taken", time.Hour, 0)
}

func TestASetUpThatPanicsIsAFailure(t *testing.T) {
	r := newTakeRig(t)
	r.answer = func() (bool, error) { panic("broke") }
	r.want(t, "the first", 0, 1)
	r.want(t, "the next", time.Hour, 1)
	if _, said := r.look(time.Hour); said == "" {
		t.Error("no alarm")
	}
}
