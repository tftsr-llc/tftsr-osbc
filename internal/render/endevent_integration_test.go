// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// Kamailio 6.1.5 skips event_route[dialog:end] when a BYE it made is answered before it has finished sending (a few calls in thousands,
// which a test cannot ask for). Here the event does nothing at all: a call the SBC ends is still released.
// An early-offer session is under the caller's tag and a late-offer one under the callee's: each is released.
func TestACallTheSBCEndsIsReleasedEvenWithoutTheEndEvent(t *testing.T) {
	for name, scenario := range map[string]string{"early offer": "forced-end", "late offer": "late-offer-call-sbc"} {
		t.Run(name, func(t *testing.T) { releasedWithoutTheEndEvent(t, scenario) })
	}
}

func releasedWithoutTheEndEvent(t *testing.T, scenario string) {
	s := startSBC(t, func(f Files) {
		const head = "event_route[dialog:end] {\n"
		if !strings.Contains(f["kamailio.cfg"], head) {
			t.Fatal("no end event in the configuration")
		}
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], head, head+"\texit;\n", 1)
	})
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(s.dir, "ngtool"), "./test/ngtool") //nolint:gosec // a test
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building ngtool: %v\n%s", err, out)
	}
	result := s.probeAsync(scenario)
	s.waitFor("established", 20*time.Second)
	listed, err := sigstatus.ListDialogs(s.rpc)
	if err != nil || len(listed) != 1 {
		t.Fatalf("%v %+v", err, listed)
	}
	sessions := func() bool {
		list, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=list", "limit:=100")
		if err != nil {
			t.Fatal(err, list)
		}
		return strings.Contains(list, `"`+listed[0].CallID+`"`)
	}
	if !sessions() || s.callSlots() != 1 {
		t.Fatalf("the call holds neither a media session nor a slot: %d", s.callSlots())
	}
	if _, err := s.rpc("dlg.end_dlg", int(listed[0].Entry), int(listed[0].ID)); err != nil {
		t.Fatal(err)
	}
	if got := result(); got != "trunk=BYE caller=BYE" {
		t.Fatalf("%s", got)
	}
	for end := time.Now().Add(10 * time.Second); sessions() || s.callSlots() != 0; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still held: a media session %v, %d call slots", sessions(), s.callSlots())
		}
	}
}
