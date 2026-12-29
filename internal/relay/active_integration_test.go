// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package relay

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The command that makes a node's sessions its own writes every one of them to the peer's database (a takeover, and again when that database comes back). Calls are
// set up and answered all that time: an offer waits for the write of one session or two, not for the whole command. A signalling service that waits two seconds for
// the relay would otherwise take it for dead, on a busy pair, at the moment of the takeover.
func TestOffersGoOnWhileEverySessionIsWrittenToThePeer(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	rigSessionDB(t)
	ng, _, _ := rigRelay(t, 1, "--port-max=60000") // 6,000 calls take 24,000 ports
	const calls = 6000
	offer := func(id string) {
		t.Helper()
		sdp := "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"
		if _, err := ng.Do(context.Background(), map[string]any{"command": "offer", "call-id": id, "from-tag": "f", "ICE": "remove", "sdp": sdp}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range calls {
		offer("c" + strconv.Itoa(i))
	}
	bulk := &Client{Addr: ng.Addr, TCP: true, Timeout: time.Minute}
	t.Cleanup(func() { _ = bulk.Close() })
	// Only what "active" and the offers from here on write is in the peer's database afterwards.
	peer := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(context.Background(), "valkey-cli", append([]string{"-n", "2"}, args...)...).Output() //nolint:gosec // fixed commands of this test
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	peer("flushdb")
	var took time.Duration
	var reply string
	done := make(chan error, 1)
	go func() {
		at := time.Now()
		var err error
		reply, err = bulk.CLI(context.Background(), "active")
		took = time.Since(at)
		done <- err
	}()
	worst, n := time.Duration(0), 0
	for running := true; running; n++ {
		at := time.Now()
		offer("new" + strconv.Itoa(n))
		worst = max(worst, time.Since(at))
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !strings.Contains(reply, "owned (active)") {
		t.Fatalf("active answered %q", reply)
	}
	if kept, err := strconv.Atoi(peer("dbsize")); err != nil || kept < calls+n {
		t.Fatalf("the peer's database holds %d sessions of %d", kept, calls+n)
	}
	t.Logf("%d sessions written in %s; the slowest of %d offers meanwhile %s", calls, took, n, worst)
	if worst > max(took/4, 100*time.Millisecond) {
		t.Errorf("an offer waited %s of the %s the command took", worst, took)
	}
}
