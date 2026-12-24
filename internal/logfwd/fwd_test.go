// SPDX-License-Identifier: AGPL-3.0-only

package logfwd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// harness: a fake journalctl (a shell script that logs its arguments and prints the lines of a data file after the cursor it is given, as the real one
// does), a recording sender and a state directory.
type harness struct {
	t     *testing.T
	dir   string
	data  string
	args  string
	state string
	jctl  string
	snd   *fakeSender
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	d := t.TempDir()
	h := &harness{t: t, dir: d, data: filepath.Join(d, "journal.json"), args: filepath.Join(d, "args.log"), state: filepath.Join(d, "state"), jctl: filepath.Join(d, "journalctl"), snd: &fakeSender{}}
	if err := os.MkdirAll(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	// cat and awk, not a loop of the shell: that reads a long line a byte at a time, which took more than ten seconds on a busy machine
	script := `#!/bin/sh
echo "$*" >> "` + h.args + `"
case "$*" in *--lines=1*) tail -n 1 "` + h.data + `"; exit 0;; esac
after=""
for a in "$@"; do case "$a" in --after-cursor=*) after="${a#--after-cursor=}";; esac; done
[ -z "$after" ] && { cat "` + h.data + `"; exit 0; }
awk -v mark='"__CURSOR":"'"$after"'"' 'found; index($0, mark) { found = 1 }' "` + h.data + `"
exit 0
`
	if err := os.WriteFile(h.jctl, []byte(script), 0o700); err != nil { //nolint:gosec // a test fake
		t.Fatal(err)
	}
	h.write()
	return h
}

func cur(n int) string { return fmt.Sprintf("s=a;i=%d;b=b;m=1;t=1;x=1", n) }

func (h *harness) entry(n int, msg string) string {
	b, _ := json.Marshal(map[string]any{"__CURSOR": cur(n), "__REALTIME_TIMESTAMP": fmt.Sprint(1765000000000000 + n), "PRIORITY": "6", "MESSAGE": msg, "_SYSTEMD_UNIT": "x.service"})
	return string(b)
}

// write replaces the journal with the given raw lines.
func (h *harness) write(lines ...string) {
	h.t.Helper()
	if err := os.WriteFile(h.data, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) cursor() string {
	b, _ := os.ReadFile(filepath.Join(h.state, "cursor"))
	return strings.TrimSpace(string(b))
}

func (h *harness) calls() string {
	b, _ := os.ReadFile(h.args)
	return string(b)
}

func (h *harness) opts() Options {
	return Options{Journalctl: h.jctl, StateDir: h.state, Hostname: "sbc1", MinBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond, Logf: func(string, ...any) {}}
}

func cfgWith(mut func(*Config)) Config {
	c := Config{URL: "https://c", MinPriority: 6, BatchSize: 100, BatchSeconds: 1}
	if mut != nil {
		mut(&c)
	}
	return c
}

// start runs the shipper; the returned function stops it and waits.
func (h *harness) start(c Config) (stop func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c, h.opts(), h.snd) }()
	return func() error { cancel(); return <-done }
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

type fakeSender struct {
	mu        sync.Mutex
	failFirst int
	poison    string
	batches   [][]string
	attempts  int
}

func (s *fakeSender) SendLogs(_ context.Context, body []byte) error {
	var d otlpDoc
	if err := json.Unmarshal(body, &d); err != nil {
		return err
	}
	var msgs []string
	for _, rl := range d.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, r := range sl.LogRecords {
				msgs = append(msgs, r["body"].(map[string]any)["stringValue"].(string))
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts++
	if s.failFirst > 0 {
		s.failFirst--
		return errors.New("the collector is down")
	}
	if s.poison != "" {
		for _, m := range msgs {
			if m == s.poison {
				return &alarm.Rejected{Who: "the OTLP endpoint", Status: 400}
			}
		}
	}
	s.batches = append(s.batches, msgs)
	return nil
}

func (s *fakeSender) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, b := range s.batches {
		out = append(out, b...)
	}
	return out
}

func (s *fakeSender) tries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

func TestEntriesAreShippedAndTheCursorFollowsTheAnswer(t *testing.T) {
	h := newHarness(t)
	h.write(h.entry(1, "one"), h.entry(2, "two"), h.entry(3, "three"))
	stop := h.start(cfgWith(func(c *Config) { c.FromStart = true }))
	eventually(t, "three records", func() bool { return len(h.snd.all()) == 3 })
	eventually(t, "the cursor", func() bool { return h.cursor() == cur(3) })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.snd.all(), ","); got != "one,two,three" {
		t.Errorf("order: %s", got)
	}
	if !strings.Contains(h.calls(), "--lines=all") || strings.Contains(h.calls(), "--lines=1") {
		t.Errorf("a first start from the beginning reads it all:\n%s", h.calls())
	}
	st, err := os.ReadFile(filepath.Join(h.state, "status.json"))
	if err != nil || !strings.Contains(string(st), `"shipped":3`) {
		t.Errorf("status %s %v", st, err)
	}
	if fi, _ := os.Stat(filepath.Join(h.state, "cursor")); fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("the state file is %v", fi.Mode())
	}
}

func TestAFirstStartShipsOnlyWhatComesAfter(t *testing.T) {
	h := newHarness(t)
	h.write(h.entry(1, "old1"), h.entry(2, "old2"))
	stop := h.start(cfgWith(nil))
	eventually(t, "the starting point", func() bool { return h.cursor() == cur(2) })
	time.Sleep(100 * time.Millisecond)
	if n := len(h.snd.all()); n != 0 {
		t.Fatalf("the old entries were shipped: %v", h.snd.all())
	}
	h.write(h.entry(1, "old1"), h.entry(2, "old2"), h.entry(3, "new"))
	eventually(t, "the new entry", func() bool { return len(h.snd.all()) == 1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if h.snd.all()[0] != "new" || h.cursor() != cur(3) {
		t.Errorf("%v %s", h.snd.all(), h.cursor())
	}
}

func TestARestartContinuesAfterTheCursor(t *testing.T) {
	h := newHarness(t)
	h.write(h.entry(1, "one"), h.entry(2, "two"), h.entry(3, "three"))
	if err := os.WriteFile(filepath.Join(h.state, "cursor"), []byte(cur(2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := h.start(cfgWith(nil))
	eventually(t, "the entry after the cursor", func() bool { return len(h.snd.all()) == 1 })
	_ = stop()
	if h.snd.all()[0] != "three" {
		t.Errorf("%v", h.snd.all())
	}
	if !strings.Contains(h.calls(), "--after-cursor="+cur(2)) {
		t.Errorf("calls:\n%s", h.calls())
	}
}

func TestTheCursorStaysWhereItWasWhileTheCollectorFails(t *testing.T) {
	h := newHarness(t)
	h.snd.failFirst = 5
	h.write(h.entry(0, "zero"), h.entry(1, "one"), h.entry(2, "two"))
	if err := os.WriteFile(filepath.Join(h.state, "cursor"), []byte(cur(0)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := h.start(cfgWith(nil))
	eventually(t, "five failed tries", func() bool { return h.snd.tries() >= 5 })
	if got := h.cursor(); got != cur(0) {
		t.Errorf("the cursor moved to %s with nothing delivered", got)
	}
	eventually(t, "the delivery", func() bool { return len(h.snd.all()) == 2 })
	eventually(t, "the cursor", func() bool { return h.cursor() == cur(2) })
	_ = stop()
	if got := strings.Join(h.snd.all(), ","); got != "one,two" {
		t.Errorf("lost or reordered: %s", got)
	}
	st, _ := os.ReadFile(filepath.Join(h.state, "status.json"))
	if !strings.Contains(string(st), "last_success") {
		t.Errorf("status %s", st)
	}
}

func TestARefusedEntryIsDroppedAndTheRestGoesOn(t *testing.T) {
	h := newHarness(t)
	h.snd.poison = "poison"
	h.write(h.entry(0, "z"), h.entry(1, "a"), h.entry(2, "b"), h.entry(3, "poison"), h.entry(4, "d"))
	if err := os.WriteFile(filepath.Join(h.state, "cursor"), []byte(cur(0)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := h.start(cfgWith(nil))
	eventually(t, "the cursor past the refused entry", func() bool { return h.cursor() == cur(4) })
	_ = stop()
	if got := strings.Join(h.snd.all(), ","); got != "a,b,d" {
		t.Errorf("delivered %s", got)
	}
	st, _ := os.ReadFile(filepath.Join(h.state, "status.json"))
	if !strings.Contains(string(st), `"dropped":1`) {
		t.Errorf("status %s", st)
	}
}

func TestBatchesAreAtMostBatchSize(t *testing.T) {
	h := newHarness(t)
	var l []string
	for i := 1; i <= 7; i++ {
		l = append(l, h.entry(i, fmt.Sprint("m", i)))
	}
	h.write(l...)
	stop := h.start(cfgWith(func(c *Config) { c.FromStart, c.BatchSize = true, 3 }))
	eventually(t, "seven records", func() bool { return len(h.snd.all()) == 7 })
	_ = stop()
	h.snd.mu.Lock()
	defer h.snd.mu.Unlock()
	for _, b := range h.snd.batches {
		if len(b) > 3 {
			t.Errorf("a batch of %d", len(b))
		}
	}
}

func TestJournalctlIsRunWithArgumentsAndNoShell(t *testing.T) {
	h := newHarness(t)
	h.write(h.entry(1, "x"))
	stop := h.start(cfgWith(func(c *Config) {
		c.FromStart, c.MinPriority, c.Units = true, 4, []string{"kamailio.service", "sshd.service"}
	}))
	eventually(t, "a call", func() bool { return h.calls() != "" })
	_ = stop()
	first := strings.Split(strings.TrimSpace(h.calls()), "\n")[0]
	for _, want := range []string{"--output=json", "--follow", "--no-pager", "--all", "--priority=4", "--unit=kamailio.service", "--unit=sshd.service", "--lines=all"} {
		if !strings.Contains(" "+first+" ", " "+want+" ") {
			t.Errorf("%q is not among the arguments: %s", want, first)
		}
	}
}

func TestLinesThatAreNotEntriesAreSkipped(t *testing.T) {
	h := newHarness(t)
	h.write(h.entry(1, "one"), "this is not json", `{"MESSAGE":"no cursor"}`, strings.Repeat("x", MaxLine+10), h.entry(2, "two"))
	stop := h.start(cfgWith(func(c *Config) { c.FromStart = true }))
	eventually(t, "both good entries", func() bool { return len(h.snd.all()) == 2 })
	eventually(t, "the cursor", func() bool { return h.cursor() == cur(2) })
	_ = stop()
}

func TestAStateFileThatIsNotACursorStopsTheService(t *testing.T) {
	h := newHarness(t)
	for _, bad := range []string{"--vacuum-size=1\n", "has space\n", strings.Repeat("a", 5000), "s=a;i=1\nsecond line\n"} {
		if err := os.WriteFile(filepath.Join(h.state, "cursor"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		err := run(context.Background(), cfgWith(nil), h.opts(), h.snd)
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if h.calls() != "" {
		t.Errorf("journalctl was run with a bad cursor:\n%s", h.calls())
	}
}

func TestTheRetryDelayDoublesUpToTheCap(t *testing.T) {
	d := time.Second
	var got []time.Duration
	for i := 0; i < 8; i++ {
		got = append(got, d)
		d = nextBackoff(d, MaxBackoff)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Errorf("step %d: %v", i, got[i])
		}
	}
}

func TestReadLineBoundsMemory(t *testing.T) {
	in := "short\n" + strings.Repeat("y", 300) + "\nlast\n"
	r := bufio.NewReaderSize(strings.NewReader(in), 16)
	var got []string
	var long []bool
	for {
		l, tooLong, err := readLine(r, 100)
		if err != nil {
			break
		}
		got, long = append(got, string(l)), append(long, tooLong)
	}
	if len(got) != 3 || got[0] != "short" || got[2] != "last" || !long[1] || long[0] || long[2] || len(got[1]) > 100 {
		t.Errorf("%q %v", got, long)
	}
	// a last line without a newline is still a line
	l, _, err := readLine(bufio.NewReader(bytes.NewBufferString("tail")), 100)
	if err != nil || string(l) != "tail" {
		t.Errorf("%q %v", l, err)
	}
}
