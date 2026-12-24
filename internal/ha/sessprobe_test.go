// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeDB is a database that answers the probe as the real one would: AUTH, then SET with an expiry.
func fakeDB(t *testing.T, password string, reply func(cmd []string) string) netip.AddrPort {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				authed := false
				for {
					cmd, err := readCommand(r)
					if err != nil {
						return
					}
					if reply != nil {
						if out := reply(cmd); out != "" {
							_, _ = c.Write([]byte(out))
							continue
						}
					}
					switch strings.ToUpper(cmd[0]) {
					case "AUTH":
						if len(cmd) == 2 && cmd[1] == password {
							authed = true
							_, _ = c.Write([]byte("+OK\r\n"))
						} else {
							_, _ = c.Write([]byte("-WRONGPASS invalid username-password pair or user is disabled.\r\n"))
						}
					case "SET":
						if !authed {
							_, _ = c.Write([]byte("-NOAUTH Authentication required.\r\n"))
						} else {
							_, _ = c.Write([]byte("+OK\r\n"))
						}
					default:
						_, _ = c.Write([]byte("-ERR unknown command\r\n"))
					}
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// readCommand reads one command in the protocol's array-of-bulk-strings form.
func readCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n := 0
	for _, ch := range strings.TrimSpace(line)[1:] {
		n = n*10 + int(ch-'0')
	}
	var out []string
	for i := 0; i < n; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(line)[1:])
		if err != nil {
			return nil, err
		}
		b := make([]byte, size+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		out = append(out, string(b[:size]))
	}
	return out, nil
}

func TestTheProbeWritesAKeyWithTheRightPasswordAndSaysSoOtherwiseWithoutTheValueOfIt(t *testing.T) {
	pw := strings.Repeat("ab", 32)
	addr := fakeDB(t, pw, nil)
	if err := (&SessionProbe{Addr: addr, Password: pw}).Probe(context.Background()); err != nil {
		t.Fatalf("the right password: %v", err)
	}
	err := (&SessionProbe{Addr: addr, Password: strings.Repeat("cd", 32)}).Probe(context.Background())
	if err == nil || strings.Contains(err.Error(), strings.Repeat("cd", 32)) || strings.Contains(err.Error(), pw) {
		t.Fatalf("a wrong password: %v", err)
	}
	if !strings.Contains(err.Error(), "WRONGPASS") {
		t.Errorf("the reason is lost: %v", err)
	}
}

func TestTheProbeFailsOnADatabaseThatRefusesTheWriteThatIsGoneOrThatSaysNothing(t *testing.T) {
	pw := strings.Repeat("ab", 32)
	// refuses the write (read-only, out of memory)
	ro := fakeDB(t, pw, func(cmd []string) string {
		if strings.EqualFold(cmd[0], "SET") {
			return "-OOM command not allowed when used memory > 'maxmemory'.\r\n"
		}
		return ""
	})
	if err := (&SessionProbe{Addr: ro, Password: pw}).Probe(context.Background()); err == nil || !strings.Contains(err.Error(), "OOM") {
		t.Errorf("a write that is refused: %v", err)
	}
	// nothing there
	l, _ := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	gone := netip.MustParseAddrPort(l.Addr().String())
	_ = l.Close()
	if err := (&SessionProbe{Addr: gone, Password: pw}).Probe(context.Background()); err == nil {
		t.Error("a database that is not there")
	}
	// silence: the probe gives up in its time
	silent := fakeDB(t, pw, func([]string) string { time.Sleep(2 * time.Second); return "" })
	start := time.Now()
	if err := (&SessionProbe{Addr: silent, Password: pw, Timeout: 300 * time.Millisecond}).Probe(context.Background()); err == nil || time.Since(start) > time.Second {
		t.Errorf("a database that says nothing: %v after %v", err, time.Since(start))
	}
	// an answer that is not the protocol, and one that never ends
	for name, rep := range map[string]string{"junk": "hello\r\n", "long": strings.Repeat("x", 100000)} {
		a := fakeDB(t, pw, func([]string) string { return rep })
		if err := (&SessionProbe{Addr: a, Password: pw, Timeout: time.Second}).Probe(context.Background()); err == nil {
			t.Errorf("%s: taken for an answer", name)
		}
	}
}

func TestTheProbeStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pw := strings.Repeat("ab", 32)
	if err := (&SessionProbe{Addr: fakeDB(t, pw, nil), Password: pw}).Probe(ctx); err == nil {
		t.Error("a probe that was cancelled went on")
	}
}

// The loop tells the node a database cannot be written only after a few probes in a row failed (one lost packet is not an alarm), and tells that it can at the first
// that works.
func TestTheLoopRaisesAfterThreeFailuresInARowAndClearsAtTheFirstSuccess(t *testing.T) {
	var results []error
	i := 0
	type call struct {
		ok  bool
		why string
	}
	var told []call
	ctx, cancel := context.WithCancel(context.Background())
	probe := func(context.Context) error {
		e := results[i]
		i++
		return e
	}
	bad := errors.New("the database of the peer refused AUTH: -WRONGPASS")
	results = []error{nil, bad, bad, nil, bad, bad, bad, bad, nil}
	keepSessions(ctx, probe, time.Millisecond, func(ok bool, why string) {
		told = append(told, call{ok, why})
		if i == len(results) {
			cancel()
		}
	})
	if i != len(results) {
		t.Fatalf("%d probes", i)
	}
	// nothing is told by the first two failures of a run; false from the third on (while it goes on), true at every success
	want := []bool{true, true, false, false, true}
	var got []bool
	for _, c := range told {
		got = append(got, c.ok)
	}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k := range want {
		if got[k] != want[k] {
			t.Fatalf("told %v, want %v", got, want)
		}
	}
	if !strings.Contains(told[2].why, "WRONGPASS") {
		t.Errorf("no reason: %q", told[2].why)
	}
}

// A stop that arrives while a tick is already waiting starts no further probe: select picks at random between a done context and a ready tick, so the
// loop must look at the context again before it probes.
func TestAStopWithATickWaitingStartsNoFurtherProbe(t *testing.T) {
	for n := 0; n < 60; n++ {
		ctx, cancel := context.WithCancel(context.Background())
		probes := 0
		probe := func(context.Context) error { probes++; return nil }
		keepSessions(ctx, probe, time.Millisecond, func(bool, string) {
			cancel()
			time.Sleep(5 * time.Millisecond) // a tick is now buffered next to the done context
		})
		if probes != 1 {
			t.Fatalf("run %d: %d probes, want 1", n, probes)
		}
	}
}

// A probe waiting on a database that says nothing stops at once with its context, and a stop is not a failure that is told.
func TestAProbeBlockedOnASilentDatabaseStopsWithItsContext(t *testing.T) {
	pw := strings.Repeat("ab", 32)
	silent := fakeDB(t, pw, func([]string) string { time.Sleep(3 * time.Second); return "" })
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	start := time.Now()
	if err := (&SessionProbe{Addr: silent, Password: pw, Timeout: 10 * time.Second}).Probe(ctx); err == nil || time.Since(start) > time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

// The text of a refusal of AUTH is never kept beyond its code: a server that echoes its arguments must not put the password into an alarm.
func TestARefusalOfAuthIsReportedByItsCodeOnly(t *testing.T) {
	pw := strings.Repeat("ab", 32)
	addr := fakeDB(t, pw, func(cmd []string) string {
		if strings.EqualFold(cmd[0], "AUTH") {
			return "-ERR unknown command 'AUTH', with args beginning with: '" + cmd[1] + "'\r\n"
		}
		return ""
	})
	err := (&SessionProbe{Addr: addr, Password: pw}).Probe(context.Background())
	if err == nil || strings.Contains(err.Error(), pw[:8]) {
		t.Fatalf("%v", err)
	}
}

// The key of the probe lives longer than the time between two probes: a database that does not have it was restarted or was away, and lacks sessions.
func TestTheProbeSaysWhenTheDatabaseIsAFreshOne(t *testing.T) {
	pw := strings.Repeat("ab", 32)
	for answer, want := range map[string]int{":0\r\n": 1, ":1\r\n": 0, "-ERR no\r\n": 0} {
		addr := fakeDB(t, pw, func(cmd []string) string {
			if cmd[0] == "EXISTS" {
				return answer
			}
			return ""
		})
		fresh := 0
		if err := (&SessionProbe{Addr: addr, Password: pw, Fresh: func() { fresh++ }}).Probe(context.Background()); err != nil || fresh != want {
			t.Errorf("%q: %d %v", answer, fresh, err)
		}
	}
	full := fakeDB(t, pw, func(cmd []string) string {
		return map[string]string{"EXISTS": ":0\r\n", "SET": "-OOM\r\n"}[cmd[0]]
	})
	if err := (&SessionProbe{Addr: full, Password: pw, Fresh: func() { t.Error("a database that takes nothing") }}).Probe(context.Background()); err == nil {
		t.Error("the refusal is lost")
	}
}
