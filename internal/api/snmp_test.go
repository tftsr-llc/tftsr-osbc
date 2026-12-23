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
	for _, id := range snmpIDs {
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
		Counters: map[string]int64{callAttempts: 99}, TLSKnown: true, TLSOK: []string{"t-tls|192.0.2.1:5061"}, CappedCalls: []int{3, 4},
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
	if s.Product != "test" || !s.Paired || s.Role != "standby" || s.PeerRole != "active" || s.PeerState != "degraded" || s.TakingCalls != "yes" || *s.Calls != 7 || *s.CallsEarly != 1 || *s.Attempts != 99 || s.License.MaxCalls != 0 {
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

// A password file that comes after the commit is taken by itself: the running configuration is made live again, once, a little after the last upload.
func TestAnUploadedPasswordFileIsTaken(t *testing.T) {
	h, _ := filesHarness(t)
	var applies atomic.Int32
	ok := atomic.Bool{}
	h.srv.deps.Reapply = func(string) (bool, error) { applies.Add(1); return ok.Load(), nil }
	h.srv.deps.SNMP = func() (snmpagent.Status, bool, error) { return snmpagent.Status{}, true, nil }
	used := "/etc/osbc-snmp-keys/used.secret"
	h.srv.deps.FileInUse = func(p string) bool { return p == used }
	tok := h.login("alice")
	put := func(name string) {
		if r := h.do("PUT", "/v1/files/snmp/"+name, tok, FilePut{Content: "cGFzc3dvcmQx"}); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	look := func(after time.Duration) int32 {
		h.clk.advance(after)
		before := applies.Load()
		h.srv.snmpConditions()
		for range 50 {
			h.srv.snmpFiles.mu.Lock()
			flying := h.srv.snmpFiles.flying
			h.srv.snmpFiles.mu.Unlock()
			if !flying {
				break
			}
			time.Sleep(time.Millisecond)
		}
		return applies.Load() - before
	}
	put("other.secret")
	if look(time.Minute) != 0 {
		t.Error("a file nothing names makes the configuration live again")
	}
	put("used.secret")
	if look(time.Second) != 0 {
		t.Error("it did not wait for the second file")
	}
	if look(snmpFilesWait) != 1 {
		t.Error("the file is not taken")
	}
	ok.Store(true) // the first attempt found a commit in the way
	if look(time.Second) != 1 || look(time.Hour) != 0 {
		t.Error("an attempt that did nothing is made again, and one that worked is the last")
	}
}
