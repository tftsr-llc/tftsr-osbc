// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func TestACertificateThatDoesNotNameTheManagementAddressIsAnAlarmUntilItDoes(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	lacks := "10.0.0.20"
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.CertLacks = func() string { return lacks }
	})
	find := func() (out []alarm.Alarm) {
		for _, a := range e.Active() {
			if a.ID == "tls.cert.name" {
				out = append(out, a)
			}
		}
		return out
	}
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	if got := find(); len(got) != 1 || !strings.Contains(got[0].Detail, "10.0.0.20") {
		t.Fatalf("%+v", got)
	}
	lacks = "" // a new certificate, or no such address in the configuration any more
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	if got := find(); len(got) != 0 {
		t.Fatalf("the alarm stayed: %+v", got)
	}
}

func TestABootMenuThatCanBeEditedIsAnAlarm(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	open := true
	h := newHarnessWith(t, func(d *Deps) { d.Alarms, d.BootOpen = e, func() bool { return open } })
	for _, want := range []int{1, 0} {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range e.Active() {
			if a.ID == "system.boot.open" {
				n++
			}
		}
		if n != want {
			t.Errorf("%d, want %d", n, want)
		}
		open = false
	}
}

// servedCert is a certificate as the service serves it: one for each end date, the node's own first, each signed by the next in name.
func servedCert(t *testing.T, ends ...time.Time) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out := tls.Certificate{PrivateKey: k}
	for i, end := range ends {
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "cert-" + string(rune('a'+i))}, NotBefore: end.AddDate(-1, 0, 0), NotAfter: end}
		der, err := x509.CreateCertificate(rand.Reader, c, &x509.Certificate{Subject: pkix.Name{CommonName: "cert-" + string(rune('b'+i))}}, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		out.Certificate = append(out.Certificate, der)
	}
	return out
}

func TestTheEndOfTheWebCertificateIsAnAlarmThirtyDaysBeforeAndACriticalOneAfter(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, c := range []struct {
		name string
		ends []time.Duration
		want string
		text string
	}{
		{"far off", []time.Duration{31 * day}, "", ""},
		{"just over thirty days", []time.Duration{30*day + time.Second}, "", ""},
		{"thirty days", []time.Duration{30 * day}, "tls.cert.web.expiring", "2027-01-22 (30 days)"},
		{"the last hour", []time.Duration{time.Hour}, "tls.cert.web.expiring", "(0 days)"},
		{"the end", []time.Duration{0}, "tls.cert.web.expired", "ended 2026-12-23"},
		{"over", []time.Duration{-3 * day}, "tls.cert.web.expired", "ended 2026-12-20"},
		{"an intermediate ends first", []time.Duration{300 * day, 5 * day}, "tls.cert.web.expiring", "cert-b"},
		{"an intermediate has ended", []time.Duration{300 * day, -day}, "tls.cert.web.expiring", "clients may refuse"},
		{"both end, the first is said", []time.Duration{5 * day, -day}, "tls.cert.web.expiring", "cert-b"},
		{"the node's own has ended", []time.Duration{-day, -5 * day}, "tls.cert.web.expired", "cert-a"},
		{"no certificate", nil, "", ""},
	} {
		var ends []time.Time
		for _, d := range c.ends {
			ends = append(ends, now.Add(d))
		}
		got := webCertConditions(servedCert(t, ends...), now)
		if ids(got) != c.want {
			t.Errorf("%s: %q, want %q", c.name, ids(got), c.want)
			continue
		}
		if c.want != "" && (!strings.Contains(got[0].Detail, c.text) || !strings.Contains(got[0].Detail, "restart osbc-api")) {
			t.Errorf("%s: %s", c.name, got[0].Detail)
		}
	}
}

// A root that the service sends along is not looked at: the clients have their own.
func TestAnEndedRootInTheChainIsNoAlarm(t *testing.T) {
	now := time.Now()
	c := servedCert(t, now.AddDate(1, 0, 0))
	k := c.PrivateKey.(*ecdsa.PrivateKey)
	root := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "old root"}, NotBefore: now.AddDate(-2, 0, 0), NotAfter: now.AddDate(0, 0, -1)}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c.Certificate = append(c.Certificate, der)
	if got := webCertConditions(c, now); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

// The signalling certificates are managed by their own source: neither ends the alarms of the other, and a certificate that was renewed and loaded ends its alarm.
func TestTheWebCertificateAlarmStaysBesideTheSignallingOnesAndEndsWithANewCertificate(t *testing.T) {
	file := filepath.Join(t.TempDir(), "alarms.json")
	start := func(end time.Time) *alarm.Engine {
		e, err := alarm.New(file, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		h := newHarnessWith(t, func(d *Deps) {
			d.Alarms, d.ServedCert = e, servedCert(t, end)
			d.Now = time.Now
			d.Signalling = func() (sigstatus.Status, error) { return sigstatus.Status{CertsKnown: true}, nil }
		})
		for range 2 {
			if err := h.srv.SyncAlarms(); err != nil {
				t.Fatal(err)
			}
		}
		return e
	}
	web := func(e *alarm.Engine) (out []string) {
		for _, a := range e.Active() {
			if strings.HasPrefix(a.ID, "tls.cert.web.") {
				out = append(out, a.ID+" "+string(a.Severity))
			}
		}
		return out
	}
	if got := web(start(time.Now().Add(time.Hour))); strings.Join(got, ",") != "tls.cert.web.expiring major" {
		t.Fatalf("%v", got)
	}
	if got := web(start(time.Now().Add(-time.Hour))); strings.Join(got, ",") != "tls.cert.web.expired critical" {
		t.Fatalf("the restart with an ended certificate: %v", got)
	}
	if got := web(start(time.Now().AddDate(1, 0, 0))); len(got) != 0 {
		t.Fatalf("the restart with a new certificate: %v", got)
	}
}

func TestTheAlarmOfAClosedSystemThatCouldNotBeChecked(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	why := []string{"the start file on the EFI partition cannot be closed", "\"allowgroups\"\x1b[2J"}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms, d.NotChecked = e, func() []string { return why } })
	for _, want := range []bool{true, false} {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range e.Active() {
			if a.ID == "system.close.unchecked" {
				found = strings.Contains(a.Detail, "EFI partition") && strings.Contains(a.Detail, "allowgroups") && !strings.Contains(a.Detail, "\x1b")
			}
		}
		if found != want {
			t.Errorf("%v, want %v: %+v", found, want, e.Active())
		}
		why = nil
	}
}

func TestTheAlarmOfTheRecordsOfTheConsole(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	why := []string{"3 files were refused.\x1b[2J"}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms, d.ConsoleRecords = e, func() []string { return why } })
	for _, want := range []bool{true, false} {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		found := slices.ContainsFunc(e.Active(), func(a alarm.Alarm) bool {
			return a.ID == "audit.console.records" && a.Severity == alarm.Major && strings.Contains(a.Detail, "3 files") && !strings.Contains(a.Detail, "\x1b")
		})
		if found != want {
			t.Errorf("%v, want %v: %+v", found, want, e.Active())
		}
		why = nil
	}
}

func TestTheAlarmOfAChangeThatCouldNotBeTakenBack(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	why := []string{"Its files are the earlier ones again.", "Use network revert.\x1b[2J"}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms, d.NotTakenBack = e, func() []string { return why } })
	for _, want := range []bool{true, false} {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		found := slices.ContainsFunc(e.Active(), func(a alarm.Alarm) bool {
			return a.ID == "config.takeback.failed" && a.Severity == alarm.Major && strings.Contains(a.Detail, "again. Use network revert.") && !strings.Contains(a.Detail, "\x1b")
		})
		if found != want {
			t.Errorf("%v, want %v: %+v", found, want, e.Active())
		}
		why = nil
	}
}
