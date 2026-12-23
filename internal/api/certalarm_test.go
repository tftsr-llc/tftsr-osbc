// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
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
