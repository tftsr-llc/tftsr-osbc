// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The list and the release of a relay session by a person (media sessions, media release), on real data: the relay, the signalling service's dialogs,
// the reaper's judgement of what stays (reaptool publishes it as osbc-reaper does) and the root helper the console runs (osbc-maint).

// releaseRoot is the -root of the helper in the container: not on the mounted work directory, whose file modes are the host's business.
const releaseRoot = "/tmp/release-root"

// prepareRelease builds the tools into a started SBC and lays out the helper's root: the relay's configuration and the place of the list.
func prepareRelease(t *testing.T, s *sbc) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"./test/ngtool", "./test/reaptool", "./cmd/osbc-maint"} {
		b := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(s.dir, filepath.Base(pkg)), pkg) //nolint:gosec // a test
		b.Dir = root
		b.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
		if out, err := b.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", pkg, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, "offer.sdp"), []byte("v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"), 0o644); err != nil { //nolint:gosec // read by a container
		t.Fatal(err)
	}
	if out, err := s.exec("sh", "-c", "mkdir -p "+releaseRoot+"/etc/rtpengine "+releaseRoot+"/run/osbc-reaper && cp /work/rtpengine.conf "+releaseRoot+"/etc/rtpengine/"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// ng asks the relay of the SBC.
func ng(t *testing.T, s *sbc, args ...string) string {
	t.Helper()
	out, err := s.exec(append([]string{"/work/ngtool", "tcp:127.0.0.1:22222"}, args...)...)
	if err != nil {
		t.Fatalf("ngtool %v: %v\n%s", args, err, out)
	}
	return out
}

// relaySessions are the Call-IDs of the sessions the relay holds, sorted.
func relaySessions(t *testing.T, s *sbc) []string {
	t.Helper()
	var ans struct {
		Calls []string `json:"calls"`
	}
	out := ng(t, s, "command=list", "limit:=100")
	if err := json.Unmarshal([]byte(out), &ans); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	slices.Sort(ans.Calls)
	return ans.Calls
}

func seenOf(t *testing.T, s *sbc, callID string) string {
	t.Helper()
	ans := ng(t, s, "command=query", "call-id="+callID)
	return relay.SeenMark(time.Unix(queryNumber(t, ans, "created"), queryNumber(t, ans, "created_us")*1000))
}

// publishHeld publishes the list with the reaper's own judgement: the signalling service is taken to be younger than every session, so none is proven
// to be ended and every one without a dialog stays. Nothing is released by it.
func publishHeld(t *testing.T, s *sbc, dialogs ...string) {
	t.Helper()
	out, err := s.exec("/work/reaptool", "-dialogs", strings.Join(dialogs, ","), "-shift", "0s", "-up", "0s", "-held-out", releaseRoot+"/run/osbc-reaper/held.json")
	if err != nil || !strings.Contains(out, `"Deleted":0`) {
		t.Fatalf("publishing the list: %v %s", err, out)
	}
}

func heldListing(t *testing.T, s *sbc) string {
	t.Helper()
	out, err := s.exec("/work/osbc-maint", "sessions", "-root", releaseRoot)
	if err != nil {
		t.Fatalf("osbc-maint sessions: %v\n%s", err, out)
	}
	return out
}

func releaseSession(s *sbc, callID, phrase, seen string) (string, error) {
	return s.exec("/work/osbc-maint", "release-session", "-call-id", callID, "-confirm", phrase, "-seen", seen, "-root", releaseRoot)
}

// listEntry is what the list says of one session: its line and the line under it.
func listEntry(t *testing.T, listing, callID string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(callID) + `(  .*)?\n.*\n.*$`).FindString(listing)
	if m == "" {
		t.Fatalf("%q is not in the list:\n%s", callID, listing)
	}
	return m
}

// A person releases one session: the live session is listed; an unknown Call-ID, the session of a call the SBC holds and a session that was replaced
// since it was seen are refused and nothing changes; with the right seen mark exactly the chosen session goes, although audio came for it.
func TestAPersonReleasesExactlyTheRelaySessionThatWasSeen(t *testing.T) {
	s := startSBC(t, nil)
	prepareRelease(t, s)
	result := s.probeAsync("hold-call")
	s.waitFor("established", 20*time.Second)
	listing, err := sigstatus.CollectDialogs(s.rpc, time.Now())
	if err != nil || len(listing.CallIDs) != 1 {
		t.Fatalf("the dialogs of a held call: %v %v", listing.CallIDs, err)
	}
	live := listing.CallIDs[0]
	const a, b = "orphan-a@release.test", "orphan-b@release.test"
	for _, id := range []string{a, b} {
		ng(t, s, "command=offer", "call-id="+id, "from-tag=ft", "sdp=@/work/offer.sdp")
	}
	before := relaySessions(t, s)
	want := []string{a, b, live}
	slices.Sort(want)
	if !slices.Equal(before, want) {
		t.Fatalf("the relay's sessions: %q, want %q", before, want)
	}
	// the live call is left in the list on purpose (its dialog is not given to the reaper), as when a call is set up after the list was made
	publishHeld(t, s)
	list := heldListing(t, s)
	for _, id := range want {
		if e := listEntry(t, list, id); strings.Contains(e, "EMERGENCY") || !strings.Contains(e, "media release "+id+" "+seenOf(t, s, id)) {
			t.Errorf("the entry of %s:\n%s", id, e)
		}
	}

	refused := func(what, id, seen, reason string) {
		t.Helper()
		out, err := releaseSession(s, id, relay.ConfirmRelease, seen)
		if err == nil || !strings.Contains(out, reason) {
			t.Errorf("%s: %v\n%s", what, err, out)
		}
		if got := relaySessions(t, s); !slices.Equal(got, before) {
			t.Fatalf("%s: the relay's sessions changed: %q, were %q", what, got, before)
		}
	}
	refused("an unknown Call-ID", "nobody@release.test", seenOf(t, s, a), "not in the list")
	refused("the session of a call the SBC holds", live, seenOf(t, s, live), "holds a call with this Call-ID")

	// another session takes the Call-ID after the person saw the first: the list still names the first
	old := seenOf(t, s, a)
	ng(t, s, "command=delete", "call-id="+a, "delete-delay:=0")
	ng(t, s, "command=offer", "call-id="+a, "from-tag=ft2", "sdp=@/work/offer.sdp")
	current := seenOf(t, s, a)
	if current == old {
		t.Fatalf("the new session has the mark of the old one: %s", current)
	}
	refused("a session that was replaced", a, old, "not the session that was shown")

	// audio comes for the session as it is now, the one to be released
	ports := regexp.MustCompile(`"local port":(\d+)`).FindAllStringSubmatch(ng(t, s, "command=query", "call-id="+a), -1)
	if len(ports) == 0 {
		t.Fatal("the session has no ports")
	}
	for _, p := range ports {
		if out, err := s.exec("bash", "-c", `printf '\x80\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01audio' >/dev/udp/127.0.0.1/`+p[1]); err != nil {
			t.Fatalf("sending a packet: %v\n%s", err, out)
		}
	}
	out, err := releaseSession(s, a, relay.ConfirmRelease, current)
	if err != nil || !strings.Contains(out, "release the relay session "+strconv.Quote(a)+" done") {
		t.Fatalf("releasing the session as it is: %v\n%s", err, out)
	}
	if !strings.Contains(out, "last packet at the release: ") || strings.Contains(out, "last packet at the release: never") {
		t.Errorf("the relay did not see the audio of the session that was released:\n%s", out)
	}
	left := slices.DeleteFunc(slices.Clone(before), func(id string) bool { return id == a })
	if got := relaySessions(t, s); !slices.Equal(got, left) {
		t.Errorf("after the release of %s: %q, want %q", a, got, left)
	}
	s.signal("continue")
	if got := result(); got != "OK" {
		t.Errorf("the call that was up: %s", got)
	}
}

// The session of a 911 call that lost its dialog (a restart of the signalling service) is shown as an emergency session, is not released with the
// phrase for another one, and is released with its own.
func TestTheSessionOfA911CallIsShownAsSuchAndNeedsItsOwnPhrase(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, ""), nil)
	prepareRelease(t, s)
	result := s.probeAsync("hold-emergency-call")
	s.waitFor("established", 20*time.Second)
	listing, err := sigstatus.CollectDialogs(s.rpc, time.Now())
	if err != nil || len(listing.CallIDs) != 1 {
		t.Fatalf("the dialogs of a held call: %v %v", listing.CallIDs, err)
	}
	sos := listing.CallIDs[0]
	const plain = "orphan@release.test"
	ng(t, s, "command=offer", "call-id="+plain, "from-tag=ft", "sdp=@/work/offer.sdp")
	// the held probe has the SIP ports, so the service is asked over its control socket whether it is up again
	s.ready = func() bool {
		_, err := s.exec("kamcmd", "core.uptime")
		return err == nil
	}
	s.stopKamailio()
	// the saved calls are lost (a restart keeps them otherwise)
	if out, err := s.exec("sed", "-i", "1!d", "/run/osbc-calls/dialog", "/run/osbc-calls/dialog_vars"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s.startKamailio(false)
	// (kamcmd, not s.rpc: that one's connection ended with the service)
	if states := s.dialogStates(); len(states) != 0 {
		t.Fatalf("the restarted service still holds a dialog: %v", states)
	}
	both := []string{sos, plain}
	slices.Sort(both)
	if got := relaySessions(t, s); !slices.Equal(got, both) {
		t.Fatalf("the relay's sessions after the restart: %q, want %q", got, both)
	}
	publishHeld(t, s)
	list := heldListing(t, s)
	if e := listEntry(t, list, sos); !strings.Contains(e, "EMERGENCY (911)") {
		t.Errorf("the 911 session is not said to be one:\n%s", e)
	}
	if e := listEntry(t, list, plain); strings.Contains(e, "EMERGENCY") {
		t.Errorf("another session is said to be a 911 one:\n%s", e)
	}
	seen := seenOf(t, s, sos)
	if out, err := releaseSession(s, sos, relay.ConfirmRelease, seen); err == nil || !strings.Contains(out, "EMERGENCY (911)") {
		t.Errorf("a 911 session with the phrase for another: %v\n%s", err, out)
	}
	if got := relaySessions(t, s); !slices.Equal(got, both) {
		t.Fatalf("a refused release changed the relay's sessions: %q", got)
	}
	if out, err := releaseSession(s, sos, relay.ConfirmReleaseEmergency, seen); err != nil {
		t.Fatalf("a 911 session with its phrase: %v\n%s", err, out)
	}
	if got := relaySessions(t, s); !slices.Equal(got, []string{plain}) {
		t.Errorf("after the release of the 911 session: %q", got)
	}
	s.signal("continue")
	_ = result() // the call has no dialog any more: what its hang-up is answered is not what this test is about
}

// What a restart would cut is asked of the relay: a session without a dialog that had a packet counts, and after RecentAudio without one it does not.
// This rests on what the real relay says of the last packet in its answer to a query.
func TestASessionWithoutADialogCountsAsAudioWhileItHasPackets(t *testing.T) {
	s := startSBC(t, nil)
	prepareRelease(t, s)
	const id = "leftover@release.test"
	ng(t, s, "command=offer", "call-id="+id, "from-tag=ft", "sdp=@/work/offer.sdp")
	ports := regexp.MustCompile(`"local port":(\d+)`).FindAllStringSubmatch(ng(t, s, "command=query", "call-id="+id), -1)
	if len(ports) == 0 {
		t.Fatal("the session has no ports")
	}
	for _, p := range ports {
		if out, err := s.exec("bash", "-c", `printf '\x80\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01audio' >/dev/udp/127.0.0.1/`+p[1]); err != nil {
			t.Fatalf("sending a packet: %v\n%s", err, out)
		}
	}
	count := func(shift time.Duration, dialogs string) relay.Leftovers {
		t.Helper()
		out, err := s.exec("/work/reaptool", "-leftovers", "-shift", shift.String(), "-dialogs", dialogs)
		var l relay.Leftovers
		if err != nil || json.Unmarshal([]byte(out), &l) != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return l
	}
	if l := count(0, ""); l != (relay.Leftovers{Sessions: 1}) {
		t.Errorf("with a packet just now: %+v", l)
	}
	if l := count(0, id); l != (relay.Leftovers{}) {
		t.Errorf("with a dialog: %+v", l)
	}
	if l := count(relay.RecentAudio+10*time.Second, ""); l != (relay.Leftovers{}) {
		t.Errorf("silent since: %+v", l)
	}
}
