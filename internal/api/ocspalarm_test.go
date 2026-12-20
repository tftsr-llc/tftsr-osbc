// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

func ost(cs ...ocsp.CertState) *ocsp.InstallStatusDoc {
	return &ocsp.InstallStatusDoc{Time: tc0, Certs: cs}
}

func cs(state ocsp.State, status ocsp.Status) ocsp.CertState {
	return ocsp.CertState{Context: "carrier", Name: "pbx.pem", State: state, Status: status, LastOK: tc0, NextUpdate: tc0.Add(time.Hour)}
}

func TestAGoodAnswerHasNoOCSPAlarm(t *testing.T) {
	var tr crlTracker
	c, m := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, ost(cs(ocsp.Valid, ocsp.Good)), nil)
	if ids(c) != "" || len(m) != len(ocspIDs) {
		t.Errorf("%s %v", ids(c), m)
	}
}

func TestARevokedPeerIsCriticalAtOnce(t *testing.T) {
	var tr crlTracker
	c, _ := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, ost(cs(ocsp.Valid, ocsp.Revoked)), nil)
	if ids(c) != "tls.ocsp.revoked/carrier/pbx.pem" {
		t.Errorf("%s", ids(c))
	}
}

func TestAnEndedAnswerRefusesThePeerAndIsSaidAtOnce(t *testing.T) {
	var tr crlTracker
	c, _ := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, ost(cs(ocsp.Expired, ocsp.Good)), nil)
	if ids(c) != "tls.ocsp.expired/carrier/pbx.pem" {
		t.Errorf("%s", ids(c))
	}
}

func TestAStaleAnswerIsMajor(t *testing.T) {
	var tr crlTracker
	c, _ := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, ost(cs(ocsp.Stale, ocsp.Good)), nil)
	if ids(c) != "tls.ocsp.stale/carrier/pbx.pem" {
		t.Errorf("%s", ids(c))
	}
}

func TestACertificateWithNoAnswerIsWaitedForAnHourThenFailsOpenWithAMajorAlarm(t *testing.T) {
	var tr crlTracker
	none := ost(ocsp.CertState{Context: "carrier", Name: "pbx.pem", State: ocsp.Missing})
	if c, _ := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, none, nil); ids(c) != "" {
		t.Errorf("at once: %s", ids(c))
	}
	if c, _ := tr.ocspConditions(tc0.Add(crlHold), []string{"carrier/pbx.pem"}, none, nil); ids(c) != "tls.ocsp.missing/carrier/pbx.pem" {
		t.Errorf("after the hold: %s", ids(c))
	}
	// a fetch that failed at once leaves no doubt: it is said without the wait
	var tr2 crlTracker
	failed := ost(ocsp.CertState{Context: "carrier", Name: "pbx.pem", State: ocsp.Missing, Error: "the responder could not be reached"})
	if c, _ := tr2.ocspConditions(tc0, []string{"carrier/pbx.pem"}, failed, nil); ids(c) != "tls.ocsp.missing/carrier/pbx.pem" {
		t.Errorf("a failed first fetch: %s", ids(c))
	}
}

func TestAFetchThatHasFailedForTwelveHoursIsSaid(t *testing.T) {
	var tr crlTracker
	c := ocsp.CertState{Context: "carrier", Name: "pbx.pem", State: ocsp.Valid, Status: ocsp.Good, LastOK: tc0.Add(-13 * time.Hour), NextUpdate: tc0.Add(time.Hour), Error: "the responder could not be reached"}
	got, _ := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, ost(c), nil)
	if ids(got) != "tls.ocsp.fetch.failing/carrier/pbx.pem" {
		t.Errorf("%s", ids(got))
	}
	c.LastOK = tc0.Add(-time.Hour)
	var tr2 crlTracker
	got, _ = tr2.ocspConditions(tc0, []string{"carrier/pbx.pem"}, ost(c), nil)
	if ids(got) != "" {
		t.Errorf("a failure of an hour is not said: %s", ids(got))
	}
}

func TestAnInstallerThatDoesNotReportIsSaidAfterTheHold(t *testing.T) {
	var tr crlTracker
	err := errors.New("x")
	if c, m := tr.ocspConditions(tc0, []string{"carrier/pbx.pem"}, nil, err); ids(c) != "" || len(m) != 1 {
		t.Errorf("at once: %s %v", ids(c), m)
	}
	if c, _ := tr.ocspConditions(tc0.Add(crlStatusHold), []string{"carrier/pbx.pem"}, nil, err); ids(c) != "tls.ocsp.status.unknown" {
		t.Errorf("after the hold: %s", ids(c))
	}
}

func TestWithNoPinnedCertificatesEveryOCSPAlarmEnds(t *testing.T) {
	var tr crlTracker
	c, m := tr.ocspConditions(tc0, nil, nil, errors.New("x"))
	if len(c) != 0 || len(m) != len(ocspIDs) {
		t.Errorf("%v %v", c, m)
	}
}

func TestACertificateThatIsNoLongerPinnedIsForgotten(t *testing.T) {
	var tr crlTracker
	tr.ocspConditions(tc0, []string{"carrier/old.pem"}, ost(ocsp.CertState{Context: "carrier", Name: "old.pem", State: ocsp.Missing}), nil)
	c, _ := tr.ocspConditions(tc0.Add(2*crlHold), []string{"carrier/pbx.pem"}, ost(cs(ocsp.Valid, ocsp.Good)), nil)
	if ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
	_ = alarm.Condition{}
}
