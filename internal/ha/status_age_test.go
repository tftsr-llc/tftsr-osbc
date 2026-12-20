// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTheRoleIsReadWithATighterAgeWhenAskedAndTheQuiesceAlarmsAreKnown(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // like the service's folder
		t.Fatal(err)
	}
	now := time.Now()
	write := func(age time.Duration, id string) string {
		p := filepath.Join(d, "status.json")
		doc := `{"time":"` + now.Add(-age).UTC().Format(time.RFC3339Nano) + `","conditions":[` + id + `],"role":"standby","term":1}`
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil { //nolint:gosec // like the service's file
			t.Fatal(err)
		}
		return p
	}
	cond := `{"id":"ha.standby.quiesced","key":"` + conditionKey + `","detail":"x"}`
	p := write(5*time.Second, cond)
	if st, conds, err := ReadNodeMaxAge(p, now, os.Geteuid(), 10*time.Second); err != nil || st.Role != "standby" || len(conds) != 1 {
		t.Fatalf("%+v %v %v", st, conds, err)
	}
	p = write(15*time.Second, "")
	if _, _, err := ReadNodeMaxAge(p, now, os.Geteuid(), 10*time.Second); !errors.Is(err, ErrStatusStale) {
		t.Errorf("a 15 s old status with a 10 s limit: %v", err)
	}
	if _, _, err := ReadNode(p, now, os.Geteuid()); err != nil {
		t.Errorf("the usual limit is still a minute: %v", err)
	}
	for _, id := range []string{"ha.standby.quiesced", "ha.active.quiesced"} {
		write(time.Second, `{"id":"`+id+`","key":"`+conditionKey+`","detail":"x"}`)
		if _, _, err := ReadNode(filepath.Join(d, "status.json"), now, os.Geteuid()); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}
