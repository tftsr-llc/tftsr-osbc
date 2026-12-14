// SPDX-License-Identifier: AGPL-3.0-only

package service

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/spool"
)

type poster struct {
	taken
	answer i3log.Result
}

func (p *poster) Send(_ context.Context, e *i3log.Event) i3log.Result {
	p.Submit(e)
	return p.answer
}

func TestRunDeliversToEveryServerAndWritesTheStatus(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	dir := t.TempDir()
	status := filepath.Join(dir, "status.json")
	s := Settings{ElementID: "sbc1.example.com", AgencyID: "county.example.org", Names: []string{"primary", "backup"},
		Spool: spool.Options{Dir: filepath.Join(dir, "spool"), Servers: []string{"https://log1.example.com", "https://log2.example.com"}, MaxBytes: 64 << 20, MaxAge: time.Hour}}
	up := &poster{answer: i3log.Result{Disposition: i3log.Delivered}}
	down := &poster{answer: i3log.Result{Disposition: i3log.Retry, Err: i3log.ErrUnreachable}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, l, s, []spool.Target{{Name: "primary", Poster: up}, {Name: "backup", Poster: down}}, status, 20*time.Millisecond)
	}()
	c, err := net.Dial("udp", l.LocalAddr().String()) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write(copyOf(goodMark, "BYE sip:a SIP/2.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	var got Status
	read := func() bool {
		b, err := os.ReadFile(status) //nolint:gosec // the test's own file
		if err != nil {
			return false
		}
		got = Status{}
		return json.Unmarshal(b, &got) == nil
	}
	wait(t, "the delivery and the failing server in the status", func() bool {
		return read() && got.Submitted == 1 && len(got.Servers) == 2 && got.Servers[0].Delivered == 1 && !got.Servers[1].Up && got.Servers[1].QueueDepth == 1
	})
	if got.Received != 1 || got.Servers[0].Name != "primary" || got.Servers[1].Name != "backup" || got.Servers[0].QueueDepth != 0 || got.Overflow || got.LostCritical {
		t.Errorf("status %+v", got)
	}
	if got.Updated.IsZero() || time.Since(got.Updated) > time.Minute {
		t.Errorf("updated %v", got.Updated)
	}
	fi, err := os.Stat(status)
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("status file mode %v err %v", fi.Mode(), err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stopping: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	// what the failing server has not taken stays on disk for the next start
	sp, err := spool.Open(s.Spool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Close() }()
	if st := sp.Stats(); st.Queues[1].Depth != 1 {
		t.Errorf("the backup's queue holds %d, want 1", st.Queues[1].Depth)
	}
}

func TestRunRefusesASpoolItCannotOpen(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err = Run(context.Background(), l, Settings{Spool: spool.Options{Dir: file, Servers: []string{"a"}, MaxBytes: 64 << 20, MaxAge: time.Hour}},
		[]spool.Target{{Name: "a", Poster: &poster{}}}, "", time.Second)
	if err == nil {
		t.Error("ran without a spool")
	}
}
