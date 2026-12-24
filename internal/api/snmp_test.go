// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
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
	if got := look(30*time.Minute+59*time.Second, snmpagent.Status{Boots: 1, BadAuth: 509}); !slices.Equal(got, []string{"snmp.auth.failed"}) {
		t.Error("the alarm is not held", got)
	}
	if got := look(32*time.Minute, snmpagent.Status{Boots: 2, BadAuth: 1, Failed: []string{"10.0.0.5: cannot assign requested address"}, MissingUsers: []string{"nms"}}); !slices.Equal(got, []string{"snmp.address.unavailable", "snmp.users.missing"}) {
		t.Error(got)
	}
	var again snmpRun
	again.conditions(tc0, snmpagent.Status{Boots: 1, BadAuth: 500}, nil)
	if c, _ := again.conditions(tc0, snmpagent.Status{Boots: 2, BadAuth: snmpAuthMany}, nil); !slices.Equal(keys(c), []string{"snmp.auth.failed"}) {
		t.Error("the count of an agent that started again is compared with that of before", keys(c))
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

// begun waits for an attempt that must have begun; one that did not is a failure and not a test that hangs.
func begun(t *testing.T, in <-chan struct{}) {
	t.Helper()
	select {
	case <-in:
	case <-time.After(time.Minute):
		t.Fatal("no attempt was made")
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
	r.look(0) // the first look asks once, whatever runs
	r.want(t, "no agent", time.Hour, 0)
	r.revision = "2"
	r.want(t, "another configuration without one", time.Hour, 0)
	r.h.srv.deps.SNMPApply, r.on = nil, true
	r.want(t, "no way to do it", time.Minute, 0)
}

// An agent that did not stop when its section was removed must still be stopped by a service that started since and never saw the section: it asks once at its first
// look, and again until that worked.
func TestAnOwedStopIsNotForgottenByARestartOfTheService(t *testing.T) {
	r := newTakeRig(t)
	r.on = false
	r.answer = func() (bool, error) { return false, errors.New("it does not stop") }
	r.want(t, "the first look", 0, 1)
	r.want(t, "again", time.Hour, 1)
	if _, said := r.look(time.Hour); said == "" {
		t.Error("no alarm")
	}
	r.answer = func() (bool, error) { return true, nil }
	r.want(t, "it stops", time.Hour, 1)
	r.want(t, "it is done", time.Hour, 0)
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
	begun(t, in)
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

// The pause after a failure is not for a file that came meanwhile.
func TestAnUploadDuringAnAttemptThatFailsDoesNotWaitForThePause(t *testing.T) {
	r := newTakeRig(t)
	r.answer = func() (bool, error) { return false, errors.New("no") }
	for range 6 {
		r.look(time.Hour)
	}
	in, out := make(chan struct{}), make(chan struct{})
	r.answer = func() (bool, error) { close(in); <-out; return false, errors.New("no") }
	r.h.clk.advance(time.Hour)
	r.h.srv.snmpConditions()
	begun(t, in)
	r.put(t, "used.secret")
	close(out)
	r.h.srv.bg.Wait()
	r.answer = func() (bool, error) { return true, nil }
	r.want(t, "the file that came meanwhile", snmpFilesWait, 1)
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

// Each condition by which the state of a trunk is told, one at a time.
func TestTheStateOfATrunkNeedsWhatItIsReadFrom(t *testing.T) {
	addrs := func(up ...bool) map[string]bool {
		m := map[string]bool{}
		for i, x := range up {
			m[fmt.Sprintf("1 sip:%d", i)] = x
		}
		return m
	}
	two := SNMPTrunk{Name: "a", Addresses: []string{"1 sip:0", "1 sip:1"}}
	tlsTwo := two
	tlsTwo.TLS = true
	onlyTLS := SNMPTrunk{Name: "a", TLS: true}
	running := sigstatus.Service{Active: true}
	for what, c := range map[string]struct {
		trunk SNMPTrunk
		sig   *sigstatus.Status
		want  string
	}{
		"nothing is known":                      {two, nil, "unknown"},
		"the service does not run":              {two, &sigstatus.Status{Addresses: addrs(true, true)}, "unknown"},
		"both up":                               {two, &sigstatus.Status{Kamailio: running, Addresses: addrs(true, true)}, "up"},
		"one up":                                {two, &sigstatus.Status{Kamailio: running, Addresses: addrs(false, true)}, "partly"},
		"none up":                               {two, &sigstatus.Status{Kamailio: running, Addresses: addrs(false, false)}, "down"},
		"one is not listed":                     {two, &sigstatus.Status{Kamailio: running, Addresses: addrs(true)}, "partly"},
		"none is listed":                        {two, &sigstatus.Status{Kamailio: running}, "unknown"},
		"another trunk's address":               {two, &sigstatus.Status{Kamailio: running, Addresses: map[string]bool{"2 sip:0": true, "2 sip:1": true}}, "unknown"},
		"no check, nothing known":               {SNMPTrunk{Name: "a"}, nil, "not_checked"},
		"TLS, the table was not read":           {onlyTLS, &sigstatus.Status{Kamailio: running, TLSOK: []string{"a|x"}}, "unknown"},
		"a name, nothing known of it":           {SNMPTrunk{Name: "a", Host: "a.example"}, &sigstatus.Status{Kamailio: running}, "not_checked"},
		"a name with an address":                {SNMPTrunk{Name: "a", Host: "a.example"}, &sigstatus.Status{Kamailio: running, DNSKnown: true, DNS: map[string]sigstatus.DNSName{"a.example": {State: 2}}}, "not_checked"},
		"a name without an address":             {SNMPTrunk{Name: "a", Host: "a.example"}, &sigstatus.Status{Kamailio: running, DNSKnown: true, DNS: map[string]sigstatus.DNSName{"a.example": {State: 3}}}, "down"},
		"TLS, verified":                         {onlyTLS, &sigstatus.Status{Kamailio: running, TLSKnown: true, TLSOK: []string{"a|x"}}, "up"},
		"TLS, not verified":                     {onlyTLS, &sigstatus.Status{Kamailio: running, TLSKnown: true, TLSOK: []string{"ab|x"}}, "down"},
		"TLS and addresses, not verified":       {tlsTwo, &sigstatus.Status{Kamailio: running, TLSKnown: true, Addresses: addrs(true, true)}, "down"},
		"TLS and addresses, the table not read": {tlsTwo, &sigstatus.Status{Kamailio: running, Addresses: addrs(true, true)}, "up"},
		"TLS and addresses, verified":           {tlsTwo, &sigstatus.Status{Kamailio: running, TLSKnown: true, TLSOK: []string{"a|x"}, Addresses: addrs(true, true)}, "up"},
	} {
		got := (&Server{}).snmpTrunks([]SNMPTrunk{c.trunk}, c.sig, tc0)
		if len(got) != 1 || got[0].State != c.want {
			t.Errorf("%s: %+v, want %s", what, got, c.want)
		}
		if up := c.want == "up" || c.want == "partly"; c.sig != nil && c.sig.Time.IsZero() && up && !got[0].LastAnswer.IsZero() {
			t.Errorf("%s: a time that is not known is told", what)
		}
	}
}

// The last answer of a trunk is when it was last found up, never after now, and is forgotten with the trunk.
func TestTheLastAnswerOfATrunk(t *testing.T) {
	s := &Server{}
	tr := []SNMPTrunk{{Name: "a", Addresses: []string{"1 sip:0"}}}
	look := func(trunks []SNMPTrunk, at time.Time, up bool) time.Time {
		got := s.snmpTrunks(trunks, &sigstatus.Status{Time: at, Kamailio: sigstatus.Service{Active: true}, Addresses: map[string]bool{"1 sip:0": up}}, tc0)
		if len(got) == 0 {
			return time.Time{}
		}
		return got[0].LastAnswer
	}
	first := tc0.Add(-time.Minute)
	if got := look(tr, first, true); !got.Equal(first) {
		t.Error(got)
	}
	if got := look(tr, tc0, false); !got.Equal(first) {
		t.Error("a trunk that is down was heard just now:", got)
	}
	look(tr, tc0.Add(time.Hour), true) // the clock was set back: not kept
	if got := look(tr, tc0, false); !got.IsZero() {
		t.Error(got)
	}
	look(tr, first, true)
	look(nil, first, true)
	if got := look(tr, tc0, false); !got.IsZero() {
		t.Error("a trunk that was away has its old time:", got)
	}
}

func TestTheCountOfCallsNeedsItsSource(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) { snmpDeps(d.Now())(d) })
	with := func(change func(*sigstatus.Status)) snmpagent.Snapshot {
		st, _ := h.srv.deps.Signalling()
		st.Counters = maps.Clone(st.Counters)
		change(&st)
		was := h.srv.deps.Signalling
		defer func() { h.srv.deps.Signalling = was }()
		h.srv.deps.Signalling = func() (sigstatus.Status, error) { return st, nil }
		return h.srv.snmpSnapshot()
	}
	if s := with(func(*sigstatus.Status) {}); s.Attempts == nil || s.CallsEarly == nil {
		t.Fatalf("%+v", s)
	}
	if s := with(func(st *sigstatus.Status) { st.CountersOK = false }); s.Attempts != nil || !s.AttemptsSince.IsZero() {
		t.Errorf("counters that were not read: %+v", s)
	}
	if s := with(func(st *sigstatus.Status) { delete(st.Counters, callAttempts) }); s.Attempts != nil {
		t.Errorf("a counter that is not there: %+v", s)
	}
	if s := with(func(st *sigstatus.Status) {
		d := *st.Dialogs
		d.Time = d.Time.Add(-time.Hour)
		st.Dialogs = &d
	}); s.CallsEarly != nil || s.Calls != nil {
		t.Errorf("an old count: %+v", s)
	}
	if s := with(func(st *sigstatus.Status) { st.Dialogs = nil }); s.CallsEarly != nil || s.Calls != nil {
		t.Errorf("no dialogs: %+v", s)
	}
}

func TestTheServicesOfTheNode(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) { snmpDeps(d.Now())(d) })
	state := func(n int, o OverviewResponse) string {
		for _, s := range h.srv.snmpServices(o) {
			if s.Number == n {
				return s.State
			}
		}
		return "absent"
	}
	lost := func(l *sigstatus.LostInfo, err error) {
		h.srv.deps.Signalling = func() (sigstatus.Status, error) { return sigstatus.Status{Lost: l}, err }
	}
	for _, c := range []struct {
		l    *sigstatus.LostInfo
		err  error
		want string
	}{{nil, nil, "absent"}, {&sigstatus.LostInfo{}, nil, "absent"}, {&sigstatus.LostInfo{Up: true}, nil, "absent"}, {&sigstatus.LostInfo{Configured: true, Up: true}, nil, "up"}, {&sigstatus.LostInfo{Configured: true}, nil, "down"}, {&sigstatus.LostInfo{Configured: true, Up: true}, errors.New("old"), "absent"}} {
		if lost(c.l, c.err); state(snmpagent.ServiceLocation, OverviewResponse{}) != c.want {
			t.Errorf("%+v %v: want %s", c.l, c.err, c.want)
		}
	}
	h.srv.deps.CDRStatus = func() (cdr.Status, error) { return cdr.Status{}, nil }
	for want, stores := range map[string][]*cdr.Store{"absent": nil, "up": {nil}} {
		h.srv.deps.CDR = func() []*cdr.Store { return stores }
		if got := state(snmpagent.ServiceCallRecords, OverviewResponse{}); got != want {
			t.Errorf("%d stores of call records: %s, want %s", len(stores), got, want)
		}
	}
	var o OverviewResponse
	o.MediaRelay.State, o.Signalling.State = "not here", "down"
	if state(snmpagent.ServiceMedia, o) != "absent" || state(snmpagent.ServiceSignalling, o) != "down" {
		t.Error("the relay or the signalling service")
	}
	o.MediaRelay.State = "down"
	if state(snmpagent.ServiceMedia, o) != "down" {
		t.Error("the relay")
	}
	for n, set := range map[int]func(func() (bool, error)){
		snmpagent.ServicePair: func(f func() (bool, error)) {
			h.srv.deps.HA = func() ([]alarm.Condition, bool, error) { a, b := f(); return nil, a, b }
		},
		snmpagent.ServiceI3: func(f func() (bool, error)) {
			h.srv.deps.I3 = func() (st service.Status, a bool, b error) { a, b = f(); return st, a, b }
		},
		snmpagent.ServiceMSRP: func(f func() (bool, error)) {
			h.srv.deps.MSRP = func() (st msrp.Status, a bool, b error) { a, b = f(); return st, a, b }
		},
		snmpagent.ServiceRecording: func(f func() (bool, error)) {
			h.srv.deps.SIPREC = func() (st siprec.ServiceStatus, a bool, b error) { a, b = f(); return st, a, b }
		},
	} {
		for want, f := range map[string]func() (bool, error){"up": func() (bool, error) { return true, nil }, "unknown": func() (bool, error) { return true, errors.New("old") }, "absent": func() (bool, error) { return false, errors.New("old") }} {
			if set(f); state(n, o) != want {
				t.Errorf("service %d is %s, want %s", n, state(n, o), want)
			}
		}
	}
}

func TestTheCertificatesInUse(t *testing.T) {
	h := newHarnessWith(t, nil)
	h.srv.deps.ServedCert = tls.Certificate{Certificate: [][]byte{[]byte("not a certificate")}}
	st := &sigstatus.Status{CertsKnown: true, Certs: []sigstatus.CertInfo{{File: "/x/ca.pem", Role: "ca", NotAfter: tc0}, {File: "/x/sbc.pem", Role: "certificate"}}}
	got := h.srv.snmpCertificates(st)
	if len(got) != 2 || got[0].Name != "ca.pem" || got[0].Use != "authority" || !got[0].NotAfter.Equal(tc0) || got[1].Use != "signalling" {
		t.Errorf("%+v", got)
	}
	st.CertsKnown = false
	if got := h.srv.snmpCertificates(st); len(got) != 0 {
		t.Errorf("certificates that are not known: %+v", got)
	}
	if got := h.srv.snmpCertificates(nil); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	h.srv.deps.ServedCert = servedCert(t, tc0.Add(time.Hour), tc0.Add(2*time.Hour)) // its own, and the one that signed it, which is not told
	if got := h.srv.snmpCertificates(nil); len(got) != 1 || got[0].Use != "management" || got[0].Name != "web interface and API" || !got[0].NotAfter.Equal(tc0.Add(time.Hour)) {
		t.Errorf("the certificate of the web interface: %+v", got)
	}
}

func TestTheAlarmsAreCountedByTheirSeverity(t *testing.T) {
	var in []alarm.Alarm
	for i, s := range []alarm.Severity{alarm.Critical, alarm.Major, alarm.Major, alarm.Minor, alarm.Minor, alarm.Minor, alarm.Warning, alarm.Warning, alarm.Warning, alarm.Warning, alarm.Info} {
		in = append(in, alarm.Alarm{Seq: uint64(i + 1), Severity: s, Acked: i%2 == 0, Title: "T", Raised: tc0}) //nolint:gosec // small
	}
	a := snmpAlarms(in)
	if a.Critical != 1 || a.Major != 2 || a.Minor != 3 || a.Warning != 4 || a.Info != 1 || a.Unacknowledged != 5 || len(a.Active) != 11 {
		t.Errorf("%+v", a)
	}
	if x := a.Active[0]; x.Seq != 11 || x.Severity != "info" || x.Title != "T" || !x.Raised.Equal(tc0) || !x.Acked || a.Active[1].Acked {
		t.Errorf("%+v", x)
	}
}

func TestAnAlarmThatIsRaisedIsInTheStateForTheAgent(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { snmpDeps(d.Now())(d); d.Alarms = e })
	if a := h.srv.snmpSnapshot().Alarms; len(a.Active) != 0 || a.Minor != 0 {
		t.Fatalf("%+v", a)
	}
	if err := e.Raise("snmp.setup.failed", "", "a detail"); err != nil {
		t.Fatal(err)
	}
	if a := h.srv.snmpSnapshot().Alarms; a.Minor != 1 || a.Unacknowledged != 1 || len(a.Active) != 1 || a.Active[0].ID != "snmp.setup.failed" || a.Active[0].Raised.IsZero() {
		t.Errorf("%+v", a)
	}
	if err := e.Clear("snmp.setup.failed", ""); err != nil {
		t.Fatal(err)
	}
	if a := h.srv.snmpSnapshot().Alarms; len(a.Active) != 0 || a.Minor != 0 {
		t.Errorf("%+v", a)
	}
}

// Only plain words of the agent are repeated: it is the one service that hears the monitoring network.
func TestWhatTheAgentSaysIsShownOnlyInPlainWords(t *testing.T) {
	const not = "the reason the agent gives cannot be shown"
	for in, want := range map[string]string{"10.0.0.5: address already in use": "10.0.0.5: address already in use", "": not, "<b>x</b>": not, "a\nb": not, "\"x\"": not, strings.Repeat("a", 400): strings.Repeat("a", 400), strings.Repeat("a", 401): not} {
		if got := snmpPlain(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	var r snmpRun
	c, _ := r.conditions(tc0, snmpagent.Status{Failed: []string{"<i>"}, MissingUsers: []string{"<i>"}}, nil)
	if len(c) != 2 || strings.Contains(c[0].Detail+c[1].Detail, "<") {
		t.Errorf("%+v", c)
	}
	if c, _ = r.conditions(tc0, snmpagent.Status{}, errors.New("<i>")); len(c) != 1 || strings.Contains(c[0].Detail, "<") {
		t.Errorf("%+v", c)
	}
}

func TestTheAlarmsOfTheAgentEndWithTheSection(t *testing.T) {
	r := newTakeRig(t)
	r.h.srv.deps.SNMP = func() (snmpagent.Status, bool, error) {
		return snmpagent.Status{MissingUsers: []string{"nms"}}, r.on, nil
	}
	all := append([]string{"snmp.setup.failed"}, snmpIDs...)
	c, managed := r.h.srv.snmpConditions()
	if !slices.Equal(keys(c), []string{"snmp.users.missing"}) || !slices.Equal(managed, all) {
		t.Errorf("%v %v", keys(c), managed)
	}
	r.h.srv.snmpAl.until = r.h.clk.now().Add(time.Hour)
	r.on = false
	if c, managed = r.h.srv.snmpConditions(); len(c) != 0 || !slices.Equal(managed, all) {
		t.Errorf("%v %v", keys(c), managed)
	}
	r.on = true // another agent, of which nothing was refused yet
	if c, _ = r.h.srv.snmpConditions(); !slices.Equal(keys(c), []string{"snmp.users.missing"}) {
		t.Errorf("%v", keys(c))
	}
	r.h.srv.bg.Wait()
}

func TestTheMetricsOfTheAgentSayWhatBecameOfAMessage(t *testing.T) {
	st, on, err := snmpagent.Status{Listening: []string{"a", "b"}, Answered: 1, Refused: 2, BadAuth: 3, Limited: 4, Dropped: 5}, true, error(nil)
	h := newHarnessWith(t, func(d *Deps) { d.SNMP = func() (snmpagent.Status, bool, error) { return st, on, err } })
	tok := h.login("vera")
	get := func() string {
		var out []string
		for _, l := range strings.Split(string(h.do("GET", "/v1/metrics", tok, nil).body), "\n") {
			if strings.HasPrefix(l, "osbc_snmp_") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	const m = `osbc_snmp_messages_total{result=`
	if got, want := get(), "osbc_snmp_up 1\nosbc_snmp_addresses 2\n"+m+`"answered"} 1`+"\n"+m+`"refused"} 2`+"\n"+m+`"bad_auth"} 3`+"\n"+m+`"limited"} 4`+"\n"+m+`"dropped"} 5`; got != want {
		t.Errorf("%s", got)
	}
	err = errors.New("old")
	if got := get(); got != "osbc_snmp_up 0" {
		t.Errorf("%s", got)
	}
	on = false
	if got := get(); got != "" {
		t.Errorf("%s", got)
	}
}
