// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The published listing is taken only while the signalling service that made it still runs: after a restart it names dialogs that are gone, and a session
// whose audio runs on would pass for one with a call record.
func TestTheListingCountsOnlyWhileTheServiceThatMadeItRuns(t *testing.T) {
	at := time.Unix(1_800_000_000, 500_000_000).UTC()
	file := filepath.Join(t.TempDir(), "dialogs.json")
	if err := os.WriteFile(file, []byte(`{"version":1,"time":"`+at.Format(time.RFC3339Nano)+`","call_ids":["a"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unit := func(state string, since int64, err error) func(...string) ([]byte, error) {
		return func(args ...string) ([]byte, error) {
			if !strings.Contains(strings.Join(args, " "), "kamailio") {
				t.Fatal(args)
			}
			return []byte("ActiveState=" + state + "\nActiveEnterTimestamp=@" + strconv.FormatInt(since, 10) + "\n"), err
		}
	}
	for name, c := range map[string]struct {
		show  func(...string) ([]byte, error)
		reads bool
	}{
		"runs since before":       {unit("active", at.Unix()-60, nil), true},
		"reloading":               {unit("reloading", at.Unix()-60, nil), true},
		"restarted since":         {unit("active", at.Unix()+5, nil), false},
		"restarted in its second": {unit("active", at.Unix(), nil), false},
		"not active":              {unit("activating", at.Unix()-60, nil), false},
		"failed":                  {unit("failed", at.Unix()-60, nil), false},
		"no time of its start":    {unit("active", 0, nil), false},
		"not told":                {unit("active", at.Unix()-60, errors.New("no bus")), false},
	} {
		ids, made, err := publishedDialogs(file, at.Add(10*time.Second), c.show)
		if c.reads != (err == nil) || c.reads && (!ids["a"] || !made.Equal(at)) {
			t.Errorf("%s: %v %v %v", name, ids, made, err)
		}
	}
}

// A relay whose unit is down carries no audio, as for the other actions (sigstatus.LeftoverAudio): it does not hold a switchover.
func TestARelayThatDoesNotRunHasNoSessionsWithoutACallRecord(t *testing.T) {
	for _, state := range []string{"inactive", "failed"} {
		show := func(...string) ([]byte, error) { return []byte("ActiveState=" + state + "\n"), nil }
		got := relayLeftovers(context.Background(), "127.0.0.1:1", "/nonexistent", time.Now(), show)
		if got.Sessions != 0 || got.Emergency != 0 {
			t.Errorf("%s: %+v", state, got)
		}
	}
}
