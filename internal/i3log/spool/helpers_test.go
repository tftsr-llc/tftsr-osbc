// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

func common(i int) i3log.Common {
	return i3log.Common{
		Time:          time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Millisecond),
		ElementID:     "sbc.example.net",
		AgencyID:      "agency1",
		CallID:        "urn:emergency:uid:callid:abcdefghij:sbc.example.net",
		IncidentID:    "urn:emergency:uid:incidentid:abcdefghij:sbc.example.net",
		CallIDSIP:     fmt.Sprintf("call-%d@198.51.100.7", i),
		IPAddressPort: "198.51.100.7:5060",
	}
}

// ev builds an event of the type; i is in the timestamp, so a test can tell events apart.
func ev(t testing.TB, typ i3log.Type, i int) *i3log.Event {
	t.Helper()
	var (
		e   *i3log.Event
		err error
	)
	c := common(i)
	body, _ := i3log.NewBody("INVITE sip:911@example.net SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.7\r\n\r\n")
	switch typ {
	case i3log.CallSignalingMessage:
		e, err = i3log.NewCallSignalingMessage(c, i3log.Incoming, body)
	case i3log.MediaStart:
		e, err = i3log.NewMediaStart(c, i3log.Incoming, "audio", body)
	case i3log.CallStart:
		e, err = i3log.NewCallStart(c, i3log.Incoming, "")
	case i3log.Route:
		e, err = i3log.NewRoute(c, "sip:psap@example.net", "")
	case i3log.LostQuery:
		e, err = i3log.NewLostQuery(c, i3log.Outgoing, "q1", body)
	default:
		t.Fatalf("no builder for %s", typ)
	}
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)} }

func opts(t testing.TB) Options {
	t.Helper()
	return Options{
		Dir: filepath.Join(t.TempDir(), "spool"), Servers: []string{"https://a.example.net/Logging/v1", "https://b.example.net/Logging/v1"},
		MaxBytes: 1 << 20, MaxAge: time.Hour, SegmentBytes: 4096, FreeReserve: 0, IntakeSize: 256, SubmitWait: 5 * time.Millisecond,
		Free: func(string) (uint64, error) { return 1 << 40, nil },
	}
}

func open(t testing.TB, o Options) *Spool {
	t.Helper()
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func eventually(t testing.TB, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func depths(s *Spool) []int {
	var d []int
	for _, q := range s.Stats().Queues {
		d = append(d, q.Depth)
	}
	return d
}

func waitDepth(t testing.TB, s *Spool, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("depth %d", n), func() bool {
		for _, d := range depths(s) {
			if d != n {
				return false
			}
		}
		return true
	})
}

// lastSegment is the newest segment file of queue i.
func lastSegment(t testing.TB, s *Spool, i int) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(s.queue(i).dir, "*.seg"))
	sort.Strings(m)
	if len(m) == 0 {
		t.Fatal("no segment")
	}
	return m[len(m)-1]
}

func truncateBy(t testing.TB, path string, n int64) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, st.Size()-n); err != nil {
		t.Fatal(err)
	}
}
