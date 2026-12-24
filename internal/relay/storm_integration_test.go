// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package relay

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

	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// relayContainer runs the image's relay on its own, with its TCP control port, and puts the named test tools (built for it) in the container. It
// returns a function that runs a docker command and the container's name.
//
// OSBC_SBC_IMAGE names another image than the one `make sbc-image` builds (to try a relay built some other way).
func relayContainer(ctx context.Context, t *testing.T, tools ...string) (func(args ...string) string, string) {
	t.Helper()
	image := testimage.Need(t) //nolint:contextcheck // it uses the context of the test
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // a test
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	name := "osbc-relay-test-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	docker("run", "-d", "--rm", "--name", name, image, "sleep", "600")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec,noctx // cleanup must run after the context ended
	dir := t.TempDir()
	for _, tool := range tools {
		bin := filepath.Join(dir, tool)
		build := exec.CommandContext(ctx, "go", "build", "-o", bin, "./test/"+tool) //nolint:gosec // a test
		build.Dir = "../.."
		build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", tool, err, out)
		}
		docker("cp", bin, name+":/usr/local/bin/"+tool)
	}
	// the log goes to a file in the container: nothing between the relay and the file may drop or merge lines
	docker("exec", "-d", name, "sh", "-c", "echo $$ >/tmp/relay.pid; exec rtpengine --foreground --log-stderr --log-level=6 --table=-1 "+
		"--interface=127.0.0.1 --listen-tcp-ng=127.0.0.1:22222 --num-threads=8 >/tmp/relay.log 2>&1")
	docker("exec", name, "sh", "-c", "for i in $(seq 100); do grep -q 'Startup complete' /tmp/relay.log && exit 0; sleep 0.1; done; cat /tmp/relay.log; exit 1")
	return docker, name
}

var newConnection = regexp.MustCompile(`New TCP control ng connection from `)

// retriedCount is how many connections ngstorm made again, from its last line.
var retriedCount = regexp.MustCompile(`retried=(\d+) sent=`)

// The relay of mr26.3.1.5 could close one TCP control connection twice (two poller threads both saw it open). The second close hits whatever has been
// given that file descriptor since, a media socket among others, and a call is left with audio one way. The package carries the upstream fix
// (docs/RTPENGINE-BUILD.md). Every close of a connection is logged, so under many short connections there must be no more "is closing" lines than
// connections, for any peer.
func TestTheRelayClosesEachControlConnectionOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	docker, name := relayContainer(ctx, t, "ngstorm")

	// "answered" is how the reaper hangs up, and is what shows the second close in the log. "mixed" adds clients that hang up without reading the answer,
	// or reset the connection (a client that gave up waiting does that): the unpatched relay dies of those with a segmentation fault.
	closed := regexp.MustCompile(`TCP control ng connection from \S+ is closing`)
	made := 0
	for _, phase := range []struct {
		hangup string
		n      int
	}{{"answered", 40000}, {"mixed", 40000}} {
		out := strings.TrimSpace(docker("exec", name, "ngstorm", "-hangup", phase.hangup, "-n", strconv.Itoa(phase.n), "-deadline", "6m"))
		made += phase.n
		time.Sleep(2 * time.Second) // the last closes
		log := docker("exec", name, "cat", "/tmp/relay.log")
		opens, closes := len(newConnection.FindAllString(log, -1)), len(closed.FindAllString(log, -1))
		t.Logf("%s: %s; since the start %d connections logged, %d closes, %d more closes than connections", phase.hangup, out, opens, closes, closes-opens)
		if state := docker("exec", name, "sh", "-c", "kill -0 $(cat /tmp/relay.pid) 2>/dev/null && echo alive || echo dead"); !strings.Contains(state, "alive") {
			t.Fatalf("%s: the relay died (%d connections logged of %d)", phase.hangup, opens, made)
		}
		// a check that saw nothing proves nothing: every connection must be in the log
		if !strings.HasSuffix(out, "failed=0") {
			t.Errorf("%s: not every connection went through: %s", phase.hangup, out)
		}
		// ngstorm makes a connection that failed on the way again (the suite runs on a loaded host): a few are no matter, but a relay that drops
		// connections must not hide behind it
		retried := 0
		if m := retriedCount.FindStringSubmatch(out); m != nil {
			retried, _ = strconv.Atoi(m[1])
		}
		if retried*100 > phase.n {
			t.Errorf("%s: %d of %d connections had to be made again: %s", phase.hangup, retried, phase.n, out)
		}
		if opens-retried < made*99/100 {
			t.Fatalf("%s: %d connections made and %d logged: the log is not complete, so closes cannot be counted", phase.hangup, made, opens)
		}
		if closes > opens {
			t.Errorf("%s: %d control connections were closed twice", phase.hangup, closes-opens)
		}
		if closes < opens {
			t.Errorf("%s: %d control connections were never closed", phase.hangup, opens-closes)
		}
		if t.Failed() {
			return
		}
	}
}

// The reaper talks to the real relay on one connection for a whole run: the relay reads that connection as a stream, so what a request leaves behind
// is read as the start of the next.
func TestTheReaperUsesOneControlConnectionForARun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	docker, name := relayContainer(ctx, t, "ngtool", "reaptool")

	const sessions = 25
	docker("exec", name, "sh", "-c", `printf 'v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n' >/tmp/offer.sdp
for i in $(seq `+strconv.Itoa(sessions)+`); do ngtool tcp:127.0.0.1:22222 command=offer call-id=reuse-$i from-tag=ft sdp=@/tmp/offer.sdp >/dev/null || exit 1; done`)
	before := len(newConnection.FindAllString(docker("exec", name, "cat", "/tmp/relay.log"), -1))
	out := docker("exec", name, "reaptool", "-dialogs", "", "-shift", "2h")
	if !strings.Contains(out, `"Deleted":`+strconv.Itoa(sessions)) || !strings.Contains(out, `"Failed":0`) || !strings.Contains(out, `"Skipped":0`) {
		t.Fatalf("releasing %d idle sessions: %s", sessions, out)
	}
	if n := len(newConnection.FindAllString(docker("exec", name, "cat", "/tmp/relay.log"), -1)) - before; n != 1 {
		t.Errorf("a run with %d sessions made %d connections to the relay", sessions, n)
	}
}
