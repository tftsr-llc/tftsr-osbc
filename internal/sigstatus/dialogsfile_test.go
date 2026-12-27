// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// The listing is what the reaper and the HA service decide from: whatever the signalling service can list must be read back, the calls array included.
func TestTheWorstListingOfTheDialogsIsReadBack(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	d := Dialogs{Version: 1, Time: now}
	// as many bytes of Call-IDs as one reply of the signalling service can carry, each byte one that JSON writes as two
	long := strings.Repeat(`"`, maxCallID)
	for n := 0; n+maxCallID <= binrpc.MaxReply; n += maxCallID {
		d.CallIDs = append(d.CallIDs, long)
		d.Calls = append(d.Calls, Call{CallID: long, Trunk: strings.Repeat(`\`, 64), Answered: now, Source: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", Started: now})
	}
	// and as many calls as a listing may have
	for len(d.Calls) < maxDialogs {
		d.CallIDs = append(d.CallIDs, "a")
		d.Calls = append(d.Calls, Call{CallID: "a", Trunk: strings.Repeat("<", 64), Answered: now, Source: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", Started: now})
	}
	path := filepath.Join(t.TempDir(), "dialogs.json")
	if err := PublishDialogs(path, d); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDialogs(path, now)
	if err != nil || len(got.CallIDs) != len(d.CallIDs) || got.CallIDs[0] != long {
		t.Fatalf("%v %d", err, len(got.CallIDs))
	}
}

// A listing that could not be read back is not put in the place of the last one.
func TestAListingThatIsTooLargeIsNotPublished(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dialogs.json")
	d := Dialogs{Version: 1, Time: time.Now(), CallIDs: []string{strings.Repeat("a", maxDialogsFile)}}
	if err := PublishDialogs(path, d); err == nil {
		t.Fatal("published a listing that no reader takes")
	}
}
