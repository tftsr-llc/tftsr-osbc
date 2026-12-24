// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

func TestTheNumberOfTheCallsIsPublishedWhileItIsCurrent(t *testing.T) {
	dir := t.TempDir()
	now0, res0 := CallsNow, CallsRestored
	CallsNow, CallsRestored = filepath.Join(dir, "now.json"), filepath.Join(dir, "restored.json")
	t.Cleanup(func() { CallsNow, CallsRestored = now0, res0 })
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if st := Collect(fakeRun(collectCmds(), nil), now); st.Calls != nil || st.Restored != nil {
		t.Errorf("%+v %+v", st.Calls, st.Restored)
	}
	put := func(at time.Time) {
		t.Helper()
		if err := keepcalls.WriteJSON(CallsNow, keepcalls.Now{Time: at, Up: 4, OneWay: 1}); err != nil {
			t.Fatal(err)
		}
		if err := keepcalls.WriteJSON(CallsRestored, keepcalls.Result{Time: at, Calls: 3, LeftOut: 1, Problem: "bad\x1b table"}); err != nil {
			t.Fatal(err)
		}
	}
	put(now.Add(-30 * time.Second))
	st := Collect(fakeRun(collectCmds(), nil), now)
	if st.Calls == nil || st.Calls.Up != 4 || st.Restored == nil || st.Restored.Problem != "bad table" {
		t.Errorf("%+v %+v", st.Calls, st.Restored)
	}
	put(now.Add(-2 * time.Minute)) // the start is long ago, which is no fault; the number of the calls is not today's
	if st := Collect(fakeRun(collectCmds(), nil), now); st.Calls != nil || st.Restored == nil {
		t.Errorf("%+v %+v", st.Calls, st.Restored)
	}
	put(now.Add(time.Hour))
	if st := Collect(fakeRun(collectCmds(), nil), now); st.Calls != nil || st.Restored != nil {
		t.Errorf("%+v %+v", st.Calls, st.Restored)
	}
	if strings.Contains(CallsNow, "/run/") {
		t.Error("the test reads the host's file")
	}
}
