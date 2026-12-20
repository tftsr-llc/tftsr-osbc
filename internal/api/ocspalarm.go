// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

// ocspIDs are the alarms about the OCSP answers of pinned peer certificates.
var ocspIDs = []string{"tls.ocsp.revoked", "tls.ocsp.expired", "tls.ocsp.stale", "tls.ocsp.missing", "tls.ocsp.fetch.failing", "tls.ocsp.status.unknown"}

// ocspConditions makes the alarms of the pinned certificates ("<context>/<file>" in certs, from the running configuration) from what the installer published.
// A revoked certificate and an answer that has ended (the peer is refused) are said at once; a certificate with no answer is waited for an hour, as a new
// context's first list is, unless its fetch has failed (the peer is not checked now, and the alarm says so). managed is every alarm of this kind.
func (t *crlTracker) ocspConditions(now time.Time, certs []string, in *ocsp.InstallStatusDoc, ierr error) (conds []alarm.Condition, managed []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(certs) == 0 {
		t.dropOCSP(nil)
		return nil, append(managed, ocspIDs...)
	}
	t.dropOCSP(certs)
	if ierr != nil || in == nil {
		// only this is said: what an installer that does not report last said is not known to be over
		managed = []string{"tls.ocsp.status.unknown"}
		if t.heldFor(now, "tls.ocsp.status.unknown", "", true, crlStatusHold) {
			conds = append(conds, alarm.Condition{ID: "tls.ocsp.status.unknown", Detail: "the installer of the OCSP answers does not report (" + crlErrClassOCSP(ierr) + "): a revoked certificate would not be noticed"})
		}
		return conds, managed
	}
	managed = append(managed, ocspIDs...)
	t.heldFor(now, "tls.ocsp.status.unknown", "", false, crlStatusHold)
	have := map[string]ocsp.CertState{}
	for _, c := range in.Certs {
		have[c.Context+"/"+c.Name] = c
	}
	for _, key := range certs {
		c, ok := have[key]
		missing := !ok || c.State == ocsp.Missing
		sure := missing && ok && c.Error != ""
		if sure || t.heldFor(now, "tls.ocsp.missing", key, missing, crlHold) {
			conds = append(conds, alarm.Condition{ID: "tls.ocsp.missing", Key: key, Detail: fmt.Sprintf("pinned certificate %s: no OCSP answer is kept, so the peer is not checked for revocation%s", key, fetchWhyOCSP(c))})
		}
		if !ok {
			continue
		}
		switch {
		case c.Status == ocsp.Revoked:
			conds = append(conds, alarm.Condition{ID: "tls.ocsp.revoked", Key: key, Detail: fmt.Sprintf("pinned certificate %s is revoked: the peer is refused", key)})
		case c.State == ocsp.Expired:
			conds = append(conds, alarm.Condition{ID: "tls.ocsp.expired", Key: key, Detail: fmt.Sprintf("pinned certificate %s: its OCSP answer ended %s and none has come since, so the peer is refused", key, c.NextUpdate.UTC().Format("2006-01-02 15:04Z"))})
		case c.State == ocsp.Stale:
			conds = append(conds, alarm.Condition{ID: "tls.ocsp.stale", Key: key, Detail: fmt.Sprintf("pinned certificate %s: its OCSP answer ends %s and the refresh has not brought a new one", key, c.NextUpdate.UTC().Format("2006-01-02 15:04Z"))})
		}
		if c.Error != "" && !missing && !c.LastOK.IsZero() && now.Sub(c.LastOK) >= crlFailingAfter {
			conds = append(conds, alarm.Condition{ID: "tls.ocsp.fetch.failing", Key: key, Detail: fmt.Sprintf("pinned certificate %s: %s", key, plain(c.Error))})
		}
	}
	return conds, managed
}

// dropOCSP forgets what was counted for a certificate that is not pinned any more.
func (t *crlTracker) dropOCSP(certs []string) {
	keep := map[string]bool{}
	for _, c := range certs {
		keep[c] = true
	}
	for _, m := range []map[string]time.Time{t.since} {
		for k := range m {
			if rest, ok := strings.CutPrefix(k, "tls.ocsp.missing/"); ok && !keep[rest] {
				delete(m, k)
			}
		}
	}
	for k := range t.raised {
		if rest, ok := strings.CutPrefix(k, "tls.ocsp.missing/"); ok && !keep[rest] {
			delete(t.raised, k)
		}
	}
}

func crlErrClassOCSP(err error) string {
	if err != nil && strings.Contains(err.Error(), "old") {
		return "the state is old"
	}
	return "the state cannot be read"
}

func fetchWhyOCSP(c ocsp.CertState) string {
	if c.Error != "" {
		return " (" + plain(c.Error) + ")"
	}
	return ""
}

// ocspConditionsOf reads what the installer published and makes the alarms.
func (s *Server) ocspConditionsOf() ([]alarm.Condition, []string) {
	now := s.deps.Now()
	var in *ocsp.InstallStatusDoc
	v, err := s.deps.OCSPInstall()
	if err == nil {
		in = &v
	}
	s.crlAl.seedOCSP(s.deps.Alarms.Active())
	return s.crlAl.ocspConditions(now, s.deps.OCSPCerts(), in, err)
}

// seedOCSP learns, once after a start, the OCSP alarms that are raised (an alarm raised before it is not held again).
func (t *crlTracker) seedOCSP(active []alarm.Alarm) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.raised == nil {
		t.raised = map[string]bool{}
	}
	if t.seededOCSP {
		return
	}
	t.seededOCSP = true
	for _, a := range active {
		if a.ID == "tls.ocsp.missing" {
			t.raised[a.ID+"/"+a.Key] = true
		}
	}
}
