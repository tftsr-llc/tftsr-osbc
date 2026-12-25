// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The reaper's whole chain on real data: the call ID the signalling service lists for a dialog (kamcmd dlg.list, read by osbc-sigstatus) is the call ID
// of the relay's session for that call, the relay lists it and says when it was last used, and the reaper leaves the session of a call that has a dialog
// alone and releases that of one that has none and has been idle.
func TestTheReaperKeepsTheSessionOfADialogAndReleasesOneWithoutIt(t *testing.T) {
	s := startSBC(t, nil)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"ngtool", "reaptool"} {
		b := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(s.dir, tool), "./test/"+tool) //nolint:gosec // a test
		b.Dir = root
		b.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
		if out, err := b.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", tool, err, out)
		}
	}
	result := s.probeAsync("hold-call")
	s.waitFor("established", 20*time.Second)
	listing, err := sigstatus.CollectDialogs(s.rpc, time.Now())
	ids := listing.CallIDs
	if err != nil || len(ids) != 1 {
		t.Fatalf("the dialogs of a held call: %v %v\n%s", ids, err, s.kamcmd("dlg.briefing"))
	}
	// the relay holds a session under that very call ID
	list, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=list", "limit:=100")
	if err != nil || !strings.Contains(list, `"`+ids[0]+`"`) {
		t.Fatalf("the relay's sessions %q do not include the call id of the dialog %q (%v)", list, ids[0], err)
	}
	query, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=query", "call-id="+ids[0])
	if err != nil || !strings.Contains(query, `"last packet"`) || !strings.Contains(query, `"last signal"`) {
		t.Fatalf("a query of the session: %v\n%s", err, query)
	}
	// the times of the session are what the reaper assumes: Unix seconds on this host's clock, and asking does not change them
	created := queryNumber(t, query, "created")
	nowOut, _ := s.exec("date", "+%s")
	if now, _ := strconv.ParseInt(strings.TrimSpace(nowOut), 10, 64); created < now-120 || created > now+5 {
		t.Fatalf("the session was created at %d and the clock says %d: the times of the relay are not Unix seconds of this clock", created, now)
	}
	time.Sleep(2 * time.Second)
	again, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=query", "call-id="+ids[0])
	if err != nil || queryNumber(t, again, "last signal") != queryNumber(t, query, "last signal") {
		t.Fatalf("asking the relay about a session changes its last signal (every query would keep it active): %v\n%s\n%s", err, query, again)
	}
	// the ports the call holds are counted from the kernel's tables
	before, err := s.exec("/work/reaptool", "-ports")
	if err != nil || !strings.Contains(before, `"total":49152`) || strings.Contains(before, `"used":0,`) {
		t.Fatalf("the ports of a call in progress: %v %s", err, before)
	}
	// with the dialog the session is left alone, two hours of idleness or not
	out, err := s.exec("/work/reaptool", "-dialogs", ids[0], "-shift", "2h")
	if err != nil || !strings.Contains(out, `"Orphans":0`) || !strings.Contains(out, `"Deleted":0`) {
		t.Fatalf("a session with a dialog: %v %s", err, out)
	}
	// without it, but with media or signalling a moment ago, it is left alone too (a call that lost its dialog in a restart has audio)
	out, err = s.exec("/work/reaptool", "-dialogs", "", "-shift", "0s")
	if err != nil || !strings.Contains(out, `"Orphans":1`) || !strings.Contains(out, `"Deleted":0`) || !strings.Contains(out, `"Active":1`) {
		t.Fatalf("a recent session without a dialog: %v %s", err, out)
	}
	// a signalling service that was started after the call began would not hold its dialog: the session stays, however idle
	out, err = s.exec("/work/reaptool", "-dialogs", "", "-shift", "2h", "-up", "0s")
	if err != nil || !strings.Contains(out, `"Kept":1`) || !strings.Contains(out, `"Deleted":0`) {
		t.Fatalf("a session older than the signalling service: %v %s", err, out)
	}
	// without a dialog and idle for two hours, it is released, and the relay no longer lists it
	out, err = s.exec("/work/reaptool", "-dialogs", "", "-shift", "2h")
	if err != nil || !strings.Contains(out, `"Deleted":1`) {
		t.Fatalf("an idle session without a dialog: %v %s", err, out)
	}
	if list, _ := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=list", "limit:=100"); strings.Contains(list, ids[0]) {
		t.Errorf("the session is still listed: %s", list)
	}
	if after, err := s.exec("/work/reaptool", "-ports"); err != nil || after == before {
		t.Errorf("releasing the session did not free its ports: %v %s (before %s)", err, after, before)
	}
	s.signal("continue")
	_ = result() // the call's hang-up finds the session gone; what it answers is not what this test is about
}

// The relay session of an emergency call carries the label that keeps the reaper from releasing it, however idle it is and whether or not a dialog holds
// it: a call that lost its dialog in a restart, silent, is the case the policy is about.
func TestTheSessionOfAnEmergencyCallIsLabelledAndNeverReaped(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, ""), nil)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"ngtool", "reaptool"} {
		b := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(s.dir, tool), "./test/"+tool) //nolint:gosec // a test
		b.Dir = root
		b.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
		if out, err := b.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", tool, err, out)
		}
	}
	result := s.probeAsync("hold-emergency-call")
	s.waitFor("established", 20*time.Second)
	listing, err := sigstatus.CollectDialogs(s.rpc, time.Now())
	ids := listing.CallIDs
	if err != nil || len(ids) != 1 {
		t.Fatalf("%v %v", ids, err)
	}
	query, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=query", "call-id="+ids[0])
	if err != nil || !strings.Contains(query, `"label":"osbc-emergency"`) {
		t.Fatalf("the session of an emergency call has no label: %v\n%s", err, query)
	}
	out, err := s.exec("/work/reaptool", "-dialogs", "", "-shift", "30h")
	if err != nil || !strings.Contains(out, `"Protected":1`) || !strings.Contains(out, `"Deleted":0`) {
		t.Fatalf("an idle emergency session without a dialog: %v %s", err, out)
	}
	s.signal("continue")
	if got := result(); got != "OK" {
		t.Errorf("the call's hang-up: %s", got)
	}
}

// The list of sessions of a busy relay is larger than a datagram: over UDP the relay does not answer at all (the reaper would stop working when it is
// needed most), over its TCP control port it does.
func TestTheReaperCanListMoreSessionsThanFitInADatagram(t *testing.T) {
	s := startSBC(t, nil)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"ngtool", "reaptool"} {
		b := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(s.dir, tool), "./test/"+tool) //nolint:gosec // a test
		b.Dir = root
		b.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
		if out, err := b.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", tool, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, "offer.sdp"), []byte("v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"), 0o644); err != nil { //nolint:gosec // read by a container
		t.Fatal(err)
	}
	const n = 2000
	if out, err := s.exec("sh", "-c", `for i in $(seq 1 `+strconv.Itoa(n)+`); do /work/ngtool tcp:127.0.0.1:22222 command=offer call-id=load-test-call-number-$i-aaaaaaaaaaaaaaaaaaaaaaaa@host.example.org from-tag=ft sdp=@/work/offer.sdp >/dev/null || exit 1; done`); err != nil {
		t.Fatalf("making %d sessions: %v\n%s", n, err, out)
	}
	// the datagram transport gets no answer (what the reaper must not depend on)
	if out, err := s.exec("/work/ngtool", "127.0.0.1:22222", "command=list", "limit:=10000"); err == nil {
		t.Logf("the list of %d sessions fits a datagram here: %.80s", n, out)
	}
	out, err := s.exec("/work/reaptool", "-dialogs", "", "-shift", "0s")
	if err != nil || !strings.Contains(out, `"Listed":`+strconv.Itoa(n)) || !strings.Contains(out, `"Active":`+strconv.Itoa(n)) || !strings.Contains(out, `"Deleted":0`) {
		t.Fatalf("%d sessions over the TCP control port: %v %s", n, err, out)
	}
	// the relay's ports are counted: 2000 sessions hold thousands, in the pool of the one address
	if p, err := s.exec("/work/reaptool", "-ports"); err != nil || strings.Contains(p, `"used":0,`) {
		t.Errorf("%v %s", err, p)
	}
}

var numberRe = map[string]*regexp.Regexp{}

// queryNumber reads a top-level number of a query answer (JSON printed by ngtool).
func queryNumber(t *testing.T, answer, key string) int64 {
	t.Helper()
	re, ok := numberRe[key]
	if !ok {
		re = regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `":(\d+)`)
		numberRe[key] = re
	}
	m := re.FindStringSubmatch(answer)
	if m == nil {
		t.Fatalf("no %q in %s", key, answer)
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	return n
}

// The memory figures are read from what the real signalling service prints (its statistics), and are plausible: a service that has just started uses a small part of
// the memory the capacity profile gives it.
func TestTheSharedMemoryIsReadFromTheRealSignallingService(t *testing.T) {
	s := startSBC(t, nil)
	u := sigstatus.ParseShmem([]byte(s.kamcmd("stats.get_statistics", "shmem:")))
	if u == nil || u.Total < 64<<20 || u.Used <= 0 || u.Percent > 60 {
		t.Fatalf("%+v\n%s", u, s.kamcmd("stats.get_statistics", "shmem:"))
	}
}
