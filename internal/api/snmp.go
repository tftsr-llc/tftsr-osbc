// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"cmp"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

// SNMPTrunk is what the state for the SNMPv3 agent needs of a trunk of the running configuration.
type SNMPTrunk struct {
	Name string
	TLS  bool // its addresses show a certificate
	// Addresses are those the signalling service checks, as it writes them; empty for a trunk that it does not check.
	Addresses []string
	Capped    bool // it has a limit of calls, so its calls are counted
}

// The alarms of the SNMPv3 agent, from the status osbc-snmp publishes (docs/MONITORING.md). None of them is about calls, so none is worse than minor.
var snmpIDs = []string{"snmp.status.unknown", "snmp.address.unavailable", "snmp.users.missing", "snmp.auth.failed"}

// snmpAuthMany is how many refused messages between two looks (30 s) are an alarm: a monitoring system with an old password asks a few times a minute.
const snmpAuthMany = 5

type snmpRun struct {
	badAuth uint64
	boots   uint32
	known   bool
	until   time.Time
}

var snmpPlainRe = regexp.MustCompile(`^[A-Za-z0-9 ,.:;()'_@/-]{1,400}$`)

// snmpPlain is what the agent says, when it is plain words: it is the one service of the SBC that hears the monitoring network, so nothing else of it is repeated.
func snmpPlain(s string) string {
	if snmpPlainRe.MatchString(s) {
		return s
	}
	return "the reason the agent gives cannot be shown"
}

// The agent gets the passwords when the configuration is made live. A password file that is uploaded later is taken without a commit: the running configuration is made
// live again as it is, which restarts the agent alone. Both files of a user are usually uploaded one after the other, so it waits a little.
const (
	snmpFilesWait  = 15 * time.Second
	snmpFilesTries = 10
)

type snmpFiles struct {
	mu     sync.Mutex
	at     time.Time // the last upload that is not taken yet; zero when there is none
	tries  int
	flying bool
}

func (f *snmpFiles) uploaded(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at, f.tries = now, 0
}

// due says whether an attempt is to be made now, and marks it as running.
func (f *snmpFiles) due(now time.Time) (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.at.IsZero() || f.flying || now.Sub(f.at) < snmpFilesWait || f.tries >= snmpFilesTries {
		return time.Time{}, false
	}
	f.flying = true
	f.tries++
	return f.at, true
}

// tried notes an attempt for the uploads until at: one that did nothing (a commit was in the way) or failed is made again at the next look.
func (f *snmpFiles) tried(at time.Time, done bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flying = false
	if done && f.at.Equal(at) {
		f.at = time.Time{}
	}
}

func (s *Server) takeSNMPFiles() {
	if s.deps.Reapply == nil {
		return
	}
	at, ok := s.snmpFiles.due(s.deps.Now())
	if !ok {
		return
	}
	go func() {
		done, err := s.deps.Reapply("a password file of the SNMPv3 agent was uploaded")
		s.snmpFiles.tried(at, done && err == nil)
	}()
}

func (r *snmpRun) conditions(now time.Time, st snmpagent.Status, err error) ([]alarm.Condition, []string) {
	if err != nil {
		return []alarm.Condition{{ID: "snmp.status.unknown", Detail: snmpPlain(err.Error())}}, []string{"snmp.status.unknown"}
	}
	var out []alarm.Condition
	if len(st.Failed) > 0 {
		out = append(out, alarm.Condition{ID: "snmp.address.unavailable", Detail: snmpPlain(strings.Join(st.Failed, "; "))})
	}
	if len(st.MissingUsers) > 0 {
		out = append(out, alarm.Condition{ID: "snmp.users.missing", Detail: snmpPlain("this node has no usable password files for " + strings.Join(st.MissingUsers, ", ") + ": upload both on this node, two different passwords of 8 characters or more")})
	}
	before := r.badAuth
	if st.Boots != r.boots {
		before = 0 // it started again and counts from zero
	}
	if r.known && st.BadAuth >= before+snmpAuthMany {
		r.until = now.Add(30 * time.Minute)
	}
	r.known, r.badAuth, r.boots = true, st.BadAuth, st.Boots
	if now.Before(r.until) {
		out = append(out, alarm.Condition{ID: "snmp.auth.failed", Detail: "an allowed source asked with a user or a password that the agent does not know, or without encryption"})
	}
	return out, snmpIDs
}

func (s *Server) snmpConditions() ([]alarm.Condition, []string) {
	st, configured, err := s.deps.SNMP()
	if !configured {
		s.snmpAl = snmpRun{}
		return nil, snmpIDs
	}
	s.takeSNMPFiles()
	return s.snmpAl.conditions(s.deps.Now(), st, err)
}

// snmpMetrics adds the metrics of the agent, only on a host configured for it.
func (s *Server) snmpMetrics(p *prom) {
	if s.deps.SNMP == nil {
		return
	}
	st, configured, err := s.deps.SNMP()
	if !configured {
		return
	}
	p.family("osbc_snmp_up", "gauge", "1 while the status of the SNMPv3 agent is current.")
	p.sample("osbc_snmp_up", b2i(err == nil))
	if err != nil {
		return
	}
	p.family("osbc_snmp_addresses", "gauge", "The addresses the SNMPv3 agent listens on.")
	p.sample("osbc_snmp_addresses", int64(len(st.Listening)))
	p.family("osbc_snmp_messages_total", "counter", "Messages the SNMPv3 agent got, by what became of them; the counts restart from zero with the agent.")
	for _, r := range []struct {
		result string
		n      uint64
	}{{"answered", st.Answered}, {"refused", st.Refused}, {"bad_auth", st.BadAuth}, {"limited", st.Limited}, {"dropped", st.Dropped}} {
		p.sample("osbc_snmp_messages_total", u2i(r.n), "result", r.result)
	}
}

// PublishSNMP writes what this service knows for the SNMPv3 agent. It only gathers what the overview and the metrics have already, from the files the other services
// publish, and asks no service. It is called at a fixed pace, by one caller.
func (s *Server) PublishSNMP(path string) error {
	return snmpagent.WriteSnapshot(path, s.snmpSnapshot())
}

func (s *Server) snmpSnapshot() snmpagent.Snapshot {
	now := s.deps.Now()
	out := snmpagent.Snapshot{Time: now, Product: s.deps.Version}
	var o OverviewResponse
	if v, err := s.overview(nil); err == nil {
		o, _ = v.(OverviewResponse)
	}
	out.TakingCalls, out.Calls, out.MemoryPercent, out.PortsPercent = o.TakingCalls, o.Calls, o.MemoryPercent, o.PortsPercent
	if out.Paired = o.HA.Configured; out.Paired {
		out.Role = o.HA.Role
		if p := o.HA.Peer; p != nil {
			out.PeerRole, out.PeerState = p.Role, p.State
		}
	}
	var sig *sigstatus.Status
	if s.deps.Signalling != nil {
		if st, err := s.deps.Signalling(); err == nil {
			sig = &st
			if d := st.Dialogs; d != nil && o.Calls != nil {
				out.CallsEarly = d.Early
			}
			if n, ok := st.Counters[callAttempts]; ok && st.CountersOK {
				out.Attempts = &n
			}
		}
	}
	if s.deps.License != nil {
		l := s.deps.License()
		out.License = &snmpagent.License{State: l.State, MaxCalls: l.MaxSessions, Expires: l.Expires}
		if l.Unlimited {
			out.License.MaxCalls = 0
		}
	}
	if s.deps.SNMPTrunks != nil {
		out.Trunks = s.snmpTrunks(s.deps.SNMPTrunks(), sig, now)
	}
	if s.deps.Alarms != nil {
		out.Alarms = snmpAlarms(s.deps.Alarms.Active())
	}
	out.Services = s.snmpServices(o)
	out.Certificates = s.snmpCertificates(sig)
	return out
}

// snmpTrunks says of each trunk what the last checks of the signalling service say. sig is nil when they are not known.
func (s *Server) snmpTrunks(trunks []SNMPTrunk, sig *sigstatus.Status, now time.Time) []snmpagent.Trunk {
	trunks = slices.Clone(trunks)
	slices.SortFunc(trunks, func(a, b SNMPTrunk) int { return cmp.Compare(a.Name, b.Name) })
	verified := map[string]bool{}
	var counts []int
	if sig != nil {
		for _, k := range sig.TLSOK {
			name, _, _ := strings.Cut(k, "|")
			verified[name] = true
		}
		capped := 0
		for _, t := range trunks {
			if t.Capped {
				capped++
			}
		}
		if len(sig.CappedCalls) == capped { // else the service runs another configuration than this one, and a count could be another trunk's
			counts = sig.CappedCalls
		}
	}
	last := map[string]time.Time{}
	var out []snmpagent.Trunk
	for _, t := range trunks {
		x := snmpagent.Trunk{Name: t.Name, State: "unknown"}
		if t.Capped && len(counts) > 0 {
			n := counts[0]
			x.Calls, counts = &n, counts[1:]
		}
		up, all := 0, 0
		if sig != nil {
			for _, a := range t.Addresses {
				if ok, known := sig.Addresses[a]; known {
					all++
					if ok {
						up++
					}
				}
			}
		}
		switch {
		case len(t.Addresses) == 0 && !t.TLS:
			x.State = "not_checked"
		case sig == nil || !sig.Kamailio.Active:
		case t.TLS && sig.TLSKnown && !verified[t.Name], all > 0 && up == 0:
			x.State = "down"
		case all > 0 && (up < all || all < len(t.Addresses)):
			x.State = "partly"
		case all > 0, len(t.Addresses) == 0 && sig.TLSKnown:
			x.State = "up"
		}
		x.LastAnswer = s.snmpLast[t.Name]
		if x.State == "up" || x.State == "partly" {
			x.LastAnswer = sig.Time
		}
		if !x.LastAnswer.IsZero() && !x.LastAnswer.After(now) {
			last[t.Name] = x.LastAnswer
		}
		out = append(out, x)
	}
	s.snmpLast = last
	return out
}

// snmpAlarms counts the active alarms and lists them without their details, which can have an address in them; the newest first.
func snmpAlarms(active []alarm.Alarm) *snmpagent.Alarms {
	out := &snmpagent.Alarms{}
	list := slices.Clone(active)
	slices.SortFunc(list, func(a, b alarm.Alarm) int { return cmp.Compare(b.Seq, a.Seq) })
	for _, a := range list {
		switch a.Severity {
		case alarm.Critical:
			out.Critical++
		case alarm.Major:
			out.Major++
		case alarm.Minor:
			out.Minor++
		case alarm.Warning:
			out.Warning++
		case alarm.Info:
			out.Info++
		}
		if !a.Acked {
			out.Unacknowledged++
		}
		if len(out.Active) < snmpagent.MaxAlarmRows {
			out.Active = append(out.Active, snmpagent.Alarm{Seq: a.Seq, ID: a.ID, Key: a.Key, Severity: string(a.Severity), Title: a.Title, Raised: a.Raised, Acked: a.Acked})
		}
	}
	return out
}

func (s *Server) snmpServices(o OverviewResponse) []snmpagent.Service {
	out := []snmpagent.Service{{Number: snmpagent.ServiceSignalling, State: o.Signalling.State}}
	if o.MediaRelay.State != "not here" {
		out = append(out, snmpagent.Service{Number: snmpagent.ServiceMedia, State: o.MediaRelay.State})
	}
	out = append(out, snmpagent.Service{Number: snmpagent.ServiceManagement, State: "up"})
	add := func(n int, configured bool, err error) {
		if !configured {
			return
		}
		state := "up"
		if err != nil {
			state = "unknown"
		}
		out = append(out, snmpagent.Service{Number: n, State: state})
	}
	if s.deps.HA != nil {
		_, configured, err := s.deps.HA()
		add(snmpagent.ServicePair, configured, err)
	}
	if s.deps.CDRStatus != nil {
		_, err := s.deps.CDRStatus()
		add(snmpagent.ServiceCallRecords, len(s.cdrStoresNow()) > 0, err)
	}
	if s.deps.Signalling != nil {
		if st, err := s.deps.Signalling(); err == nil && st.Lost != nil && st.Lost.Configured {
			state := "up"
			if !st.Lost.Up {
				state = "down"
			}
			out = append(out, snmpagent.Service{Number: snmpagent.ServiceLocation, State: state})
		}
	}
	if s.deps.I3 != nil {
		_, configured, err := s.deps.I3()
		add(snmpagent.ServiceI3, configured, err)
	}
	if s.deps.MSRP != nil {
		_, configured, err := s.deps.MSRP()
		add(snmpagent.ServiceMSRP, configured, err)
	}
	if s.deps.SIPREC != nil {
		_, configured, err := s.deps.SIPREC()
		add(snmpagent.ServiceRecording, configured, err)
	}
	return out
}

func (s *Server) snmpCertificates(sig *sigstatus.Status) []snmpagent.Certificate {
	var out []snmpagent.Certificate
	seen := map[string]int{}
	name := func(file string) string { // a file with several certificates has a row for each
		seen[file]++
		if n := seen[file]; n > 1 {
			return fmt.Sprintf("%s (%d)", file, n)
		}
		return file
	}
	if sig != nil && sig.CertsKnown {
		for _, c := range sig.Certs {
			use := "signalling"
			if c.Role == "ca" {
				use = "authority"
			}
			out = append(out, snmpagent.Certificate{Name: name(filepath.Base(c.File)), Use: use, NotAfter: c.NotAfter})
		}
	}
	if chain := s.deps.ServedCert.Certificate; len(chain) > 0 {
		if c, err := x509.ParseCertificate(chain[0]); err == nil {
			out = append(out, snmpagent.Certificate{Name: "web interface and API", Use: "management", NotAfter: c.NotAfter})
		}
	}
	slices.SortStableFunc(out, func(a, b snmpagent.Certificate) int { return cmp.Compare(a.Name, b.Name) })
	return out
}
