// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// The console of the SBC lists and releases the sessions with this program, as root.
func TestRootListsTheSessionsThatStayAndAReleaseIsChecked(t *testing.T) {
	asRoot(t, 0)
	root := t.TempDir()
	var out, errs bytes.Buffer
	if code := run([]string{"sessions", "-root", root}, &out, &errs, stopped); code != 1 || !strings.Contains(errs.String(), "no current list") {
		t.Fatal(code, errs.String())
	}
	held := filepath.Join(root, relay.HeldFile)
	if err := os.MkdirAll(filepath.Dir(held), 0o750); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := relay.PublishHeld(held, relay.HeldList{Time: now, NotJudged: 1, Sessions: []relay.HeldSession{
		{CallID: "a@h", Created: now.Add(-3 * time.Hour), LastPacket: now.Add(-2 * time.Hour), Ports: []int{30000, 30001}},
		{CallID: "sos@h", Created: now.Add(-time.Hour), Emergency: true}}}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"sessions", "-root", root}, &out, &errs, stopped); code != 0 {
		t.Fatal(code, errs.String())
	}
	for _, want := range []string{"a@h", "3h0m", "2h0m", "30000,30001", "sos@h", "EMERGENCY", "never", "1 ", "media release a@h ", "does not prove that its call is not"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is not shown:\n%s", want, out.String())
		}
	}
	errs.Reset()
	out.Reset()
	if code := run([]string{"release-session", "-call-id", "sos@h", "-confirm", relay.ConfirmRelease, "-seen", "1-0", "-root", root}, &out, &errs, stopped); code != 1 || !strings.Contains(out.String(), "EMERGENCY") {
		t.Error(code, out.String(), errs.String())
	}
	for _, args := range [][]string{{"release-session", "-root", root}, {"sessions", "extra"}} {
		if code := run(args, &out, &errs, stopped); code != 2 {
			t.Error(args, code)
		}
	}
}

func TestListingAndReleasingNeedRoot(t *testing.T) {
	asRoot(t, 1000)
	for _, args := range [][]string{{"sessions"}, {"release-session", "-call-id", "a", "-confirm", "x"}} {
		var out, errs bytes.Buffer
		if code := run(args, &out, &errs, stopped); code != 1 || !strings.Contains(errs.String(), "root") {
			t.Error(args, code, errs.String())
		}
	}
}
