// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func fake(name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	switch {
	case strings.HasPrefix(key, "systemctl show kamailio"):
		return []byte("LoadState=loaded\nActiveState=active\nNRestarts=0\n"), nil
	case strings.HasPrefix(key, "systemctl show rtpengine"):
		return []byte("LoadState=not-found\nActiveState=inactive\nNRestarts=0\n"), nil
	case strings.HasPrefix(key, "kamcmd"):
		return []byte(""), nil
	}
	return nil, errors.New("unexpected " + key)
}

// rpcOf is the control socket of a service with these calls.
func rpcOf(ids ...string) binrpc.RPC {
	return func(method string, _ ...any) ([]any, error) {
		if method == "stats.get_statistics" {
			return []any{fmt.Sprintf("dialog:active_dialogs = %d", len(ids)), "dialog:early_dialogs = 0"}, nil
		}
		var out []any
		for i, id := range ids {
			out = append(out, binrpc.Struct{{Name: "h_entry", Value: int64(1)}, {Name: "h_id", Value: int64(i + 1)}, {Name: "call-id", Value: id}})
		}
		return out, nil
	}
}

func TestPublishRefusesRootAndWritesTheStatus(t *testing.T) {
	out := filepath.Join(t.TempDir(), "status.json")
	var so, se bytes.Buffer
	now := func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }
	if code := run([]string{"publish", "-out", out}, &so, &se, fake, rpcOf(), now, 0); code != 1 || !strings.Contains(se.String(), "not run as root") {
		t.Errorf("as root: %d %q", code, se.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("root published")
	}
	so.Reset()
	if code := run([]string{"publish", "-out", out}, &so, &se, fake, rpcOf(), now, 1000); code != 0 || !strings.Contains(so.String(), "kamailio=active relay=absent") {
		t.Fatalf("as its user: %d %q %q", code, so.String(), se.String())
	}
	st, err := sigstatus.Read(out, now())
	if err != nil || !st.Kamailio.Active || st.Relay.Present {
		t.Errorf("%v %+v", err, st)
	}
	for _, bad := range [][]string{nil, {"show"}, {"publish", "extra"}, {"publish", "-x"}} {
		if code := run(bad, &so, &se, fake, rpcOf(), now, 1000); code != 2 {
			t.Errorf("%v: %d", bad, code)
		}
	}
}

func TestOnlyTheKnownProgramsAreRun(t *testing.T) {
	if _, err := execRun("sh", "-c", "echo hi"); err == nil {
		t.Error("a program that is not one of ours was run")
	}
	var l limited
	big := make([]byte, maxOutput+1)
	if _, err := l.Write(big); err != nil || !l.over {
		t.Errorf("output over the limit is not noticed: %v %v", err, l.over)
	}
}

func unitLines(t *testing.T, rel string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel)) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out[l] = true
		}
	}
	return out
}

// The helper runs as root, so its unit gives it nothing it does not need: no capabilities, no network, nothing writable but its own directory.
func TestTheShippedUnitIsAsNarrowAsTheHelperIs(t *testing.T) {
	svc := unitLines(t, "packaging/sbc/osbc-sigstatus.service")
	for _, want := range []string{"ExecStart=/usr/sbin/osbc-sigstatus publish", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "IPAddressDeny=any", "ProtectSystem=strict", "User=osbc-sigstatus", "SupplementaryGroups=kamailio ngcp-rtpengine", "ReadWritePaths=/run/osbc-sigstatus",
		"RestrictAddressFamilies=AF_UNIX", "MemoryDenyWriteExecute=yes", "PrivateDevices=yes", "TimeoutStartSec=60"} {
		if !svc[want] {
			t.Errorf("osbc-sigstatus.service lacks %q", want)
		}
	}
	for l := range svc {
		if strings.HasPrefix(l, "AmbientCapabilities=") && l != "AmbientCapabilities=" || strings.HasPrefix(l, "ReadWritePaths=") && l != "ReadWritePaths=/run/osbc-sigstatus" || l == "DynamicUser=yes" {
			t.Errorf("the unit grants more than it needs: %s", l)
		}
	}
	if svc["WantedBy=multi-user.target"] || svc["[Install]"] {
		t.Error("the service is enabled by itself: only the timer starts it")
	}
	timer := unitLines(t, "packaging/sbc/osbc-sigstatus.timer")
	if !timer["OnUnitActiveSec=30s"] || !timer["Unit=osbc-sigstatus.service"] {
		t.Errorf("%v", timer)
	}
	// the published status is taken for current for two minutes: the timer must be well inside that
	if sigstatus.MaxAge < 3*30*time.Second {
		t.Errorf("MaxAge %s is not at least three runs of the timer", sigstatus.MaxAge)
	}
}

func TestTheImageShipsAndEnablesTheHelper(t *testing.T) {
	b, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	cf := string(b)
	for _, want := range []string{"./cmd/osbc-sigstatus", "/out/osbc-sigstatus", "osbc-sigstatus.service", "osbc-sigstatus.timer", "systemctl enable", "osbc-license-clock-ack.path osbc-sigstatus.timer"} {
		if !strings.Contains(cf, want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

// The directory of the status and the control socket must be reachable by the people who need them: the group of the signalling service enters
// /run/kamailio (the package makes it 0700), and the management service reads /run/osbc-sigstatus, which belongs to the helper's own user.
func TestTheDirectoriesCanBeReachedByWhoNeedsThem(t *testing.T) {
	kt := unitLines(t, "packaging/sbc/kamailio-tmpfiles.conf")
	for _, x := range []string{"x /run/kamailio/kamailio_ctl", "x /run/kamailio/kamailio.pid", "x /run/kamailio/kamailio_rpc.fifo", "x /run/kamailio/kamailio_rpc.sock"} {
		if !kt[x] {
			t.Errorf("the package's exclusion %q is lost", x)
		}
	}
	if !kt["d /run/kamailio 0750 kamailio kamailio 7d"] {
		t.Errorf("/run/kamailio: %v", kt)
	}
	ot := unitLines(t, "packaging/sbc/osbc-tmpfiles.conf")
	if !ot["d /run/osbc-sigstatus 0755 osbc-sigstatus osbc-sigstatus -"] {
		t.Errorf("/run/osbc-sigstatus: %v", ot)
	}
	b, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"useradd --system --uid 251 --gid 251 --groups kamailio", "COPY packaging/sbc/kamailio-tmpfiles.conf /etc/tmpfiles.d/kamailio.conf"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

func TestPublishAlsoWritesTheCallIDsOfTheDialogsForTheReaper(t *testing.T) {
	dir := t.TempDir()
	status, dlg := filepath.Join(dir, "status.json"), filepath.Join(dir, "dialogs.json")
	now := func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) }
	var so, se bytes.Buffer
	if code := run([]string{"publish", "-out", status, "-dialogs-out", dlg}, &so, &se, fake, rpcOf("abc@host", "def@host"), now, 1000); code != 0 {
		t.Fatalf("%d %s", code, se.String())
	}
	d, err := sigstatus.ReadDialogs(dlg, now())
	if err != nil || len(d.CallIDs) != 2 || d.CallIDs[0] != "abc@host" {
		t.Fatalf("%v %+v", err, d)
	}
	// a listing that fails leaves the old file to grow stale: the reaper then does nothing, and the status is published all the same
	_ = os.Remove(dlg)
	failing := func(method string, args ...any) ([]any, error) {
		if method == "dlg.briefing" {
			return nil, errors.New("refused")
		}
		return rpcOf()(method, args...)
	}
	so.Reset()
	if code := run([]string{"publish", "-out", status, "-dialogs-out", dlg}, &so, &se, fake, failing, now, 1000); code != 0 {
		t.Fatalf("%d %s", code, se.String())
	}
	if _, err := os.Stat(dlg); err == nil {
		t.Error("a listing that failed was published as if it were empty")
	}
}

// "Drained" rests on this order (internal/maint): the quiesce is read before the calls are listed, so a count of none was taken while
// new calls were already refused.
func TestTheQuiesceIsReadBeforeTheDialogsAreListed(t *testing.T) {
	var asked []string
	runner := func(name string, args ...string) ([]byte, error) {
		asked = append(asked, strings.Join(args, " "))
		if name == "systemctl" {
			return []byte("LoadState=loaded\nActiveState=active\nNRestarts=0\n"), nil
		}
		return nil, nil
	}
	rpc := func(method string, args ...any) ([]any, error) {
		asked = append(asked, method)
		return rpcOf()(method, args...)
	}
	dir := t.TempDir()
	var out, errs bytes.Buffer
	if code := run([]string{"publish", "-out", filepath.Join(dir, "s.json"), "-dialogs-out", filepath.Join(dir, "d.json")}, &out, &errs, runner, rpc, time.Now, 1000); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	at := func(sub string) int {
		return slices.IndexFunc(asked, func(a string) bool { return strings.HasSuffix(a, sub) })
	}
	if q, l := at("htable.dump maint"), at("dlg.briefing"); q < 0 || l < 0 || q > l {
		t.Errorf("%v", asked)
	}
}

// Ended dialogs that the service still lists are no calls up: the published count is the service's own, the file for the reaper has them all.
func TestThePublishedCountOfCallsDoesNotHoldTheEndedDialogs(t *testing.T) {
	dir := t.TempDir()
	status, dlg := filepath.Join(dir, "status.json"), filepath.Join(dir, "dialogs.json")
	now := func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) }
	rpc := func(method string, _ ...any) ([]any, error) {
		if method == "stats.get_statistics" {
			return []any{"dialog:active_dialogs = 1", "dialog:early_dialogs = 1"}, nil
		}
		var out []any
		for i, id := range []string{"a@h", "b@h", "c@h", "d@h"} { // two up, two ended
			out = append(out, binrpc.Struct{{Name: "h_entry", Value: int64(1)}, {Name: "h_id", Value: int64(i + 1)}, {Name: "call-id", Value: id}})
		}
		return out, nil
	}
	var so, se bytes.Buffer
	if code := run([]string{"publish", "-out", status, "-dialogs-out", dlg}, &so, &se, fake, rpc, now, 1000); code != 0 {
		t.Fatalf("%d %s", code, se.String())
	}
	st, err := sigstatus.Read(status, now())
	if err != nil || st.Dialogs == nil || st.Dialogs.Count != 2 {
		t.Fatalf("%v %+v", err, st.Dialogs)
	}
	if d, err := sigstatus.ReadDialogs(dlg, now()); err != nil || len(d.CallIDs) != 4 {
		t.Errorf("the reaper's listing has the ended dialogs: %v %+v", err, d)
	}
}

// What only the SNMPv3 agent shows costs commands to the signalling service: without the agent there is none of them, and with it the previous status is gone by.
func TestTheTrunksAreAskedForOnlyWhileTheAgentRuns(t *testing.T) {
	dir := t.TempDir()
	out, agent := filepath.Join(dir, "status.json"), filepath.Join(dir, "agent")
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var ran []string
	runner := func(name string, args ...string) ([]byte, error) {
		if slices.Contains(args, "ActiveEnterTimestamp") {
			ran = append(ran, "since")
			return []byte("ActiveEnterTimestamp=@1700000000\n"), nil
		}
		if slices.Contains(args, "dispatcher.list") {
			ran = append(ran, "dispatcher")
		}
		return fake(name, args...)
	}
	stats := 0
	rpc := func(method string, args ...any) ([]any, error) {
		switch method {
		case "dlg.profile_get_size":
			ran = append(ran, args[0].(string)) //nolint:forcetypeassert // the test's own
			if args[0] == "cap_2" {
				return nil, errors.New("404")
			}
			return []any{int64(4)}, nil
		case "stats.get_statistics":
			stats++
			return []any{"dialog:active_dialogs = 1", "dialog:early_dialogs = 1"}, nil
		}
		return rpcOf("a", "b")(method, args...)
	}
	look := func(after time.Duration, want ...string) sigstatus.Status {
		t.Helper()
		ran, stats = nil, 0
		var so, se bytes.Buffer
		now := func() time.Time { return at.Add(after) }
		if code := run([]string{"publish", "-out", out, "-dialogs-out", filepath.Join(dir, "dialogs.json"), "-snmp-agent-dir", agent}, &so, &se, runner, rpc, now, 1000); code != 0 {
			t.Fatalf("%d %s", code, se.String())
		}
		if !slices.Equal(ran, want) {
			t.Errorf("after %s: %q, want %q", after, ran, want)
		}
		if stats != 2 {
			t.Errorf("the calls are counted %d times", stats)
		}
		st, err := sigstatus.Read(out, now())
		if err != nil || st.Dialogs == nil || st.Dialogs.Early == nil || *st.Dialogs.Early != 1 {
			t.Fatalf("%+v %v", st, err)
		}
		return st
	}
	if st := look(0); st.CappedCalls != nil || !st.KamailioSince.IsZero() {
		t.Errorf("%+v", st)
	}
	if err := os.Mkdir(agent, 0o750); err != nil {
		t.Fatal(err)
	}
	look(30*time.Second, "since", "dispatcher", "cap_1", "cap_2")
	if st := look(60*time.Second, "since", "dispatcher"); !slices.Equal(st.CappedCalls, []int{4}) {
		t.Errorf("%+v", st)
	}
	look(90*time.Second, "since", "dispatcher", "cap_1", "cap_2")
}
