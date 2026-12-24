// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type fakeRelay struct {
	calls   map[string]relay.Session
	deleted []string
}

func (f *fakeRelay) List(context.Context) ([]string, error) {
	var ids []string
	for id := range f.calls {
		ids = append(ids, id)
	}
	return ids, nil
}
func (f *fakeRelay) Query(_ context.Context, id string) (relay.Session, error) {
	return f.calls[id], nil
}
func (f *fakeRelay) Delete(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return nil
}

func lab(t *testing.T, dialogs []string, ports int) (args []string, f *fakeRelay) {
	t.Helper()
	dir := t.TempDir()
	d := filepath.Join(dir, "dialogs.json")
	if err := sigstatus.PublishDialogs(d, sigstatus.Dialogs{Version: 1, Time: now.Add(-10 * time.Second), CallIDs: dialogs}); err != nil {
		t.Fatal(err)
	}
	s := filepath.Join(dir, "status.json")
	st := sigstatus.Status{Version: 1, Time: now.Add(-10 * time.Second), Relay: sigstatus.Service{Present: true, Active: true, State: "active"}}
	if ports >= 0 {
		st.Ports = &sigstatus.PortUsage{Used: ports, Total: 100, Percent: ports}
	}
	if err := sigstatus.Publish(s, st); err != nil {
		t.Fatal(err)
	}
	f = &fakeRelay{calls: map[string]relay.Session{
		"live":   {Created: now.Add(-9 * time.Hour), LastSignal: now.Add(-9 * time.Hour), LastPacket: now.Add(-9 * time.Hour)},
		"orphan": {Created: now.Add(-2 * time.Hour), LastSignal: now.Add(-2 * time.Hour), LastPacket: now.Add(-2 * time.Hour)},
		"quiet":  {Created: now.Add(-20 * time.Minute), LastSignal: now.Add(-20 * time.Minute), LastPacket: now.Add(-20 * time.Minute)},
	}}
	conf := filepath.Join(dir, "rtpengine.conf")
	if err := os.WriteFile(conf, []byte("[rtpengine]\nlisten-ng = 127.0.0.1:2223\nlisten-tcp-ng = 127.0.0.1:2223\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"-dialogs", d, "-status", s, "-relay-conf", conf, "-media-dir", dir}, f
}

func exec(args []string, f *fakeRelay, euid int) (int, string, string) {
	var so, se bytes.Buffer
	code := run(args, &so, &se, func(string) relay.Relay { return f }, func() time.Time { return now }, euid)
	return code, so.String(), se.String()
}

func TestTheReaperReleasesTheOrphanThatIsIdleAndNothingElse(t *testing.T) {
	args, f := lab(t, []string{"live"}, 10)
	code, out, errs := exec(args, f, 1000)
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "orphan" {
		t.Fatalf("deleted %v (the quiet one has been idle 20 minutes: less than the hour)", f.deleted)
	}
	if !strings.Contains(out, "released 1") {
		t.Errorf("%q", out)
	}
}

func TestWhenThePortsAreNearlyUsedUpTheIdleTimeIsShort(t *testing.T) {
	args, f := lab(t, []string{"live"}, 95)
	if code, _, errs := exec(args, f, 1000); code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	if len(f.deleted) != 2 {
		t.Fatalf("deleted %v: at 90%% of the ports a session quiet for 20 minutes is released too", f.deleted)
	}
}

func TestTheReaperDoesNothingWithoutAFreshListingOfTheDialogs(t *testing.T) {
	args, f := lab(t, nil, 10)
	if err := os.Remove(args[1]); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := exec(args, f, 1000); code != 1 || len(f.deleted) != 0 {
		t.Fatalf("a missing listing: %d %v", code, f.deleted)
	}
	// a listing from five minutes ago
	args, f = lab(t, nil, 10)
	later := func() time.Time { return now.Add(5 * time.Minute) }
	var so, se bytes.Buffer
	if code := run(args, &so, &se, func(string) relay.Relay { return f }, later, 1000); code != 1 || len(f.deleted) != 0 {
		t.Fatalf("a stale listing: %d %v %s", code, f.deleted, se.String())
	}
}

func TestTheReaperRefusesRootAndBadArguments(t *testing.T) {
	args, f := lab(t, nil, 10)
	if code, _, errs := exec(args, f, 0); code != 1 || !strings.Contains(errs, "root") {
		t.Errorf("%d %q", code, errs)
	}
	for _, bad := range [][]string{{"x"}, {"-idle", "1s"}, {"-idle", "-5m"}, {"-max", "0"}, {"-idle-critical", "2m"}, {"-idle-critical", "2h"}} {
		a, f := lab(t, nil, 10)
		if code, _, _ := exec(append(a, bad...), f, 1000); code == 0 {
			t.Errorf("%v was accepted", bad)
		}
	}
}

func TestTheShippedUnitsRunItAsAUserOfItsOwnWithNothingButTheLoopback(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return "\n" + string(b)
	}
	unit := read("packaging/sbc/osbc-reaper.service")
	for _, want := range []string{
		"\nUser=osbc-reaper\n", "\nGroup=osbc-reaper\n", "\nExecStart=/usr/sbin/osbc-reaper\n", "\nCapabilityBoundingSet=\n", "\nNoNewPrivileges=yes\n",
		"\nIPAddressDeny=any\n", "\nIPAddressAllow=localhost\n", "\nRestrictAddressFamilies=AF_INET AF_INET6\n", "\nRestrictNetworkInterfaces=lo\n", "\nProtectSystem=strict\n", "\nSystemCallFilter=@system-service\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("osbc-reaper.service lacks %q", strings.TrimSpace(want))
		}
	}
	// no group of the signalling service (it reads a file the helper publishes, and deletes only relay sessions); the relay's group only reads the relay's
	// configuration (its control port)
	if strings.Count(unit, "SupplementaryGroups") != 1 || !strings.Contains(unit, "\nSupplementaryGroups=ngcp-rtpengine\n") {
		t.Error("the reaper is in the relay's group and no other")
	}
	if timer := read("packaging/sbc/osbc-reaper.timer"); !strings.Contains(timer, "\nOnUnitActiveSec=60s\n") || !strings.Contains(timer, "\nUnit=osbc-reaper.service\n") {
		t.Errorf("the timer:\n%s", timer)
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"osbc-reaper.service", "osbc-reaper.timer", "useradd --system --uid 252", "/usr/sbin/osbc-reaper"} {
		if !strings.Contains(cf, want) {
			t.Errorf("the image lacks %q", want)
		}
	}
}

func TestTheReaperDoesNothingWithoutARelayOnThisHostOrWithoutItsTCPPort(t *testing.T) {
	args, f := lab(t, nil, 10)
	// a relay on another host: the status says there is no unit here
	if err := sigstatus.Publish(args[3], sigstatus.Status{Version: 1, Time: now.Add(-10 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	code, out, _ := exec(args, f, 1000)
	if code != 0 || !strings.Contains(out, "no media relay on this host") || len(f.deleted) != 0 {
		t.Fatalf("%d %q %v", code, out, f.deleted)
	}
	// a relay whose configuration has no TCP control port
	args, f = lab(t, nil, 10)
	if err := os.WriteFile(args[5], []byte("[rtpengine]\nlisten-ng = 127.0.0.1:2223\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := exec(args, f, 1000); code != 1 || !strings.Contains(errs, "TCP control port") || len(f.deleted) != 0 {
		t.Fatalf("%d %q %v", code, errs, f.deleted)
	}
	// no current status: nothing is known, nothing is released
	args, f = lab(t, nil, 10)
	if err := os.Remove(args[3]); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := exec(args, f, 1000); code != 1 || len(f.deleted) != 0 {
		t.Fatalf("%d %v", code, f.deleted)
	}
}

func TestTheReaperDoesNothingWhileTheRelayIsNotRunning(t *testing.T) {
	args, f := lab(t, nil, 10)
	if err := sigstatus.Publish(args[3], sigstatus.Status{Version: 1, Time: now.Add(-10 * time.Second), Relay: sigstatus.Service{Present: true, State: "failed"}}); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := exec(args, f, 1000); code != 0 || !strings.Contains(out, "not running") || len(f.deleted) != 0 {
		t.Fatalf("%d %q", code, out)
	}
}

type closingRelay struct {
	fakeRelay
	closed int
}

func (c *closingRelay) Close() error { c.closed++; return nil }

func TestTheReaperClosesItsConnectionToTheRelayAtTheEndOfARun(t *testing.T) {
	args, f := lab(t, []string{"live"}, 10)
	rl := &closingRelay{fakeRelay: *f}
	var so, se bytes.Buffer
	if code := run(args, &so, &se, func(string) relay.Relay { return rl }, func() time.Time { return now }, 1000); code != 0 {
		t.Fatalf("%d %s", code, se.String())
	}
	if rl.closed != 1 {
		t.Errorf("closed %d times", rl.closed)
	}
}

// mediaRelay is a relay in whose call "live" two sources send at once.
type mediaRelay struct {
	*fakeRelay
	n     int64
	moved bool // the relay sends elsewhere than before, and it is an emergency call
	slow  int  // so many more calls in doubt
}

func (m *mediaRelay) List(ctx context.Context) ([]string, error) {
	ids, err := m.fakeRelay.List(ctx)
	for i := range m.slow {
		ids = append(ids, fmt.Sprintf("doubt%d", i))
	}
	return ids, err
}

func (m *mediaRelay) MediaOf(_ context.Context, id string) (relay.MediaCall, error) {
	m.n += 50
	s := relay.MediaStream{Far: "a", Packets: m.n * 2, Sources: map[string]int64{"1": m.n}}
	if id == "live" || strings.HasPrefix(id, "doubt") {
		s.Sources["2"] = m.n
	}
	if m.moved {
		s.Far, s.Signalled, s.Fixed = "b", "a", true
	}
	return relay.MediaCall{Emergency: m.moved && id == "live", Streams: map[string]relay.MediaStream{"t/1": s}}, nil
}

// The watch over the sources of media does not depend on the listing of the dialogs, which only the release needs.
func TestTheSourcesOfMediaAreWatchedWithOrWithoutTheDialogs(t *testing.T) {
	args, f := lab(t, []string{"live"}, 10)
	m := &mediaRelay{fakeRelay: f}
	var so, se bytes.Buffer
	do := func() int {
		return run(args, &so, &se, func(string) relay.Relay { return m }, func() time.Time { return now }, 1000)
	}
	if code := do(); code != 0 || se.Len() != 0 {
		t.Fatalf("%d %s", code, se.String())
	}
	file := filepath.Join(args[len(args)-1], "media.json")
	r, err := sigstatus.ReadMedia(file, now)
	if err != nil || r.Unexpected.Total != 1 || r.Unexpected.Names[0] != "live" {
		t.Fatalf("%+v %v", r, err)
	}
	if err := os.Remove(args[1]); err != nil { // the listing
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if code := do(); code != 1 {
		t.Errorf("code %d", code)
	}
	if r, err = sigstatus.ReadMedia(file, now); err != nil || r.Unexpected.Total != 1 {
		t.Errorf("the state of the last run was not used: %+v %v", r, err)
	}
	// the far address of an emergency call that changed is told apart from the others, and that a look was not complete is written to the journal
	old := relay.MediaStream{Far: "a", Signalled: "a", Fixed: true}
	prev := relay.MediaState{Time: now, Seen: map[string]relay.MediaCall{"live": {Streams: map[string]relay.MediaStream{"t/1": old}}}}
	b, _ := json.Marshal(prev)
	if err := os.WriteFile(filepath.Join(args[len(args)-1], "state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	m.moved, m.slow = true, relay.MediaDoubts
	se.Reset()
	do()
	if r, err = sigstatus.ReadMedia(file, now); err != nil || r.ChangedEmergency.Now != 1 || r.Changed.Now != 0 || !r.Incomplete || !strings.Contains(se.String(), "not every call") {
		t.Errorf("%+v %v %q", r, err, se.String())
	}
	m.slow = 0
	// a directory that is not there is told, and keeps nothing from being released
	args[len(args)-1] = filepath.Join(t.TempDir(), "none")
	se.Reset()
	do()
	if !strings.Contains(se.String(), "not looked at") {
		t.Errorf("%q", se.String())
	}
}
