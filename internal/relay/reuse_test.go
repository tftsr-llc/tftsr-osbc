// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// streamRelay is the relay's TCP control port as it reads a connection: a stream in which each request is "everything up to the first space" (the
// cookie, which is echoed) and a dictionary. Nothing is skipped between requests, so a byte sent after a dictionary is part of the next cookie.
type streamRelay struct {
	addr string
	// answer returns what is written back for the nth request (from 1) and whether the connection is closed after it.
	answer func(n int, cookie string) (string, bool)

	mu          sync.Mutex
	conns       int
	requests    int
	cookies     []string
	connections []net.Conn
}

func newStreamRelay(t *testing.T, answer func(n int, cookie string) (string, bool)) *streamRelay {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &streamRelay{addr: l.Addr().String(), answer: answer}
	t.Cleanup(func() {
		_ = l.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, c := range r.connections {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns++
			r.connections = append(r.connections, c)
			r.mu.Unlock()
			go r.serve(c)
		}
	}()
	return r
}

func (r *streamRelay) serve(c net.Conn) {
	var buf []byte
	chunk := make([]byte, 4096)
	for {
		n, err := c.Read(chunk)
		if err != nil {
			return
		}
		buf = append(buf, chunk[:n]...)
		for {
			cookie, body, ok := strings.Cut(string(buf), " ")
			if !ok {
				break
			}
			_, rest, err := decode([]byte(body))
			if err != nil {
				break
			}
			buf = rest
			r.mu.Lock()
			r.requests++
			r.cookies = append(r.cookies, cookie)
			nth := r.requests
			r.mu.Unlock()
			out, hangUp := r.answer(nth, cookie)
			_, _ = c.Write([]byte(out))
			if hangUp {
				_ = c.Close()
				return
			}
		}
	}
}

func (r *streamRelay) seen() (int, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns, append([]string(nil), r.cookies...)
}

const okDict = "d6:result2:oke"

func ping(c *Client) error {
	_, err := c.Do(context.Background(), map[string]any{"command": "ping"})
	return err
}

func TestTheTCPClientSendsItsCommandsOnOneConnection(t *testing.T) {
	r := newStreamRelay(t, func(_ int, cookie string) (string, bool) { return cookie + " " + okDict, false })
	c := &Client{Addr: r.addr, TCP: true, Timeout: time.Second}
	defer func() { _ = c.Close() }()
	for i := range 20 {
		if err := ping(c); err != nil {
			t.Fatalf("command %d: %v", i+1, err)
		}
	}
	conns, cookies := r.seen()
	if conns != 1 {
		t.Errorf("%d connections for 20 commands", conns)
	}
	for _, k := range cookies {
		if strings.HasPrefix(k, ",") {
			t.Fatalf("the cookie %q starts with what was left of the request before", k)
		}
	}
}

func TestARefusedCommandKeepsTheConnection(t *testing.T) {
	r := newStreamRelay(t, func(n int, cookie string) (string, bool) {
		if n == 1 {
			return cookie + " d12:error-reason15:Unknown call-id6:result5:errore", false
		}
		return cookie + " " + okDict, false
	})
	c := &Client{Addr: r.addr, TCP: true, Timeout: time.Second}
	defer func() { _ = c.Close() }()
	if err := ping(c); err == nil {
		t.Fatal("a refusal was taken as success")
	}
	if err := ping(c); err != nil {
		t.Fatal(err)
	}
	if conns, _ := r.seen(); conns != 1 {
		t.Errorf("%d connections", conns)
	}
}

// What is left on a connection after a bad answer or a lost one cannot be trusted: the next command is made on a new one.
func TestAfterABrokenAnswerTheNextCommandUsesANewConnection(t *testing.T) {
	for name, bad := range map[string]func(cookie string) (string, bool){
		"garbage":                   func(string) (string, bool) { return "nonsense", false },
		"another request's answer":  func(string) (string, bool) { return "5:other " + okDict, false },
		"cut off":                   func(k string) (string, bool) { return k + " d6:result", true },
		"no answer":                 func(string) (string, bool) { return "", false },
		"closed after a good reply": func(k string) (string, bool) { return k + " " + okDict, true },
	} {
		t.Run(name, func(t *testing.T) {
			r := newStreamRelay(t, func(n int, cookie string) (string, bool) {
				// the cookie of this client carries a netstring's number and colon, which the relay echoes as part of it
				if n == 1 {
					return bad(cookie)
				}
				return cookie + " " + okDict, false
			})
			c := &Client{Addr: r.addr, TCP: true, Timeout: 300 * time.Millisecond}
			defer func() { _ = c.Close() }()
			err := ping(c)
			if name != "closed after a good reply" && err == nil {
				t.Fatal("accepted")
			}
			// a connection the relay closed is only found out by using it: one command may fail, not more
			if err := ping(c); err != nil {
				if err := ping(c); err != nil {
					t.Fatal(err)
				}
			}
			if conns, _ := r.seen(); conns != 2 {
				t.Errorf("%d connections, want 2", conns)
			}
		})
	}
}

func TestAReusedConnectionTakesAnswersClosedByAComma(t *testing.T) {
	r := newStreamRelay(t, func(_ int, cookie string) (string, bool) { return cookie + " " + okDict + ",", false })
	c := &Client{Addr: r.addr, TCP: true, Timeout: time.Second}
	defer func() { _ = c.Close() }()
	for i := range 3 {
		if err := ping(c); err != nil {
			t.Fatalf("command %d: %v", i+1, err)
		}
	}
}

func TestCloseEndsTheConnectionAndTheClientCanBeUsedAgain(t *testing.T) {
	r := newStreamRelay(t, func(_ int, cookie string) (string, bool) { return cookie + " " + okDict, false })
	c := &Client{Addr: r.addr, TCP: true, Timeout: time.Second}
	if err := c.Close(); err != nil {
		t.Fatalf("closing an unused client: %v", err)
	}
	for range 2 {
		if err := ping(c); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if conns, _ := r.seen(); conns != 2 {
		t.Errorf("%d connections, want 2", conns)
	}
}
