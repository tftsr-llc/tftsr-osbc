// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The root helper is kept off the whole file system: its unit gives it the folder of the note, readable by the management service, and keeps it between its runs.
func TestTheUnitOfTheHelperHasTheFolderOfTheNote(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-apply.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RuntimeDirectory=" + path.Base(path.Dir(StaleFile)), "RuntimeDirectoryMode=0755", "RuntimeDirectoryPreserve=yes"} {
		if !strings.Contains(string(b), "\n"+want+"\n") {
			t.Errorf("osbc-apply.service lacks %s", want)
		}
	}
}

// A restart that is under way is noted and is no alarm. It is one when it was not taken back, or when it never ended: the longest apply is over.
func TestARestartUnderWayIsNoAlarm(t *testing.T) {
	root := t.TempDir()
	state := func(after time.Duration) (bool, bool) { return Alarm(root, time.Now().Add(after)) }
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ok(MarkStale(root, true))
	if alarm, relay := state(0); alarm || !relay {
		t.Fatalf("under way: %v %v", alarm, relay)
	}
	if alarm, _ := state(longestApply + time.Minute); !alarm {
		t.Fatal("never ended: no alarm")
	}
	ok(MarkLeft(root))
	if alarm, relay := state(0); !alarm || !relay {
		t.Fatalf("left over: %v %v", alarm, relay)
	}
	// the restart that is to end it does not end the alarm before it has
	ok(MarkStale(root, false))
	if alarm, relay := state(0); !alarm || !relay {
		t.Fatalf("while it is restarted: %v %v", alarm, relay)
	}
	ok(Restarted(root, true))
	if alarm, relay := state(0); alarm || relay {
		t.Fatalf("restarted: %v %v", alarm, relay)
	}
	// the signalling service alone: a relay that was noted is left over, whoever noted it
	ok(MarkStale(root, true))
	ok(Restarted(root, false))
	if alarm, relay := state(0); !alarm || !relay {
		t.Fatalf("the relay: %v %v", alarm, relay)
	}
}

func TestTheLongestApplyIsThatOfTheUnit(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-apply.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nTimeoutStartSec="+strconv.Itoa(int(longestApply/time.Second))+"\n") {
		t.Errorf("longestApply %v is not the unit's TimeoutStartSec", longestApply)
	}
}
