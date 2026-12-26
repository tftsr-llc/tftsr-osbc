// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// ng is a relay's control socket that records what it is asked and answers from a table (the answer is the bencoded text, after the cookie).
type ng struct {
	hooks map[string]func(string)
	mu    sync.Mutex
	seen  []string
	rep   map[string]string
	addr  string
}

func (n *ng) requests() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.seen...)
}

func newNG(t *testing.T, rep map[string]string) *ng {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	n := &ng{rep: rep, addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 65536)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			cookie, req, _ := strings.Cut(string(buf[:k]), " ")
			n.mu.Lock()
			n.seen = append(n.seen, req)
			var out string
			for cmd, r := range n.rep {
				if strings.Contains(req, "7:command"+itoaLen(cmd)+":"+cmd) {
					out = r
				}
			}
			var hook func(string)
			for cmd, h := range n.hooks {
				if strings.Contains(req, "7:command"+itoaLen(cmd)+":"+cmd) {
					hook = h
				}
			}
			n.mu.Unlock()
			if hook != nil {
				hook(req) // before the answer: what it changes holds for the next request
			}
			if m := legTagIn.FindStringSubmatch(req); m != nil {
				// the relay names the leg as it was asked to
				out = strings.Replace(out, "6:to-tag3:sub", "6:to-tag"+m[1]+":"+m[2], 1)
			}
			if out == "" {
				out = "d6:result5:error12:error-reason7:unknowne"
			}
			_, _ = pc.WriteTo([]byte(cookie+" "+out), from)
		}
	}()
	return n
}

// on has a function run for each request of a command.
func (n *ng) on(cmd string, fn func(req string)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.hooks == nil {
		n.hooks = map[string]func(string){}
	}
	n.hooks[cmd] = fn
}

var legTagIn = regexp.MustCompile(`6:to-tag(\d+):(osbcrec-[sc]-[0-9a-f]{8}-[0-9a-f]{16}(?:-[12])?)`)

func itoaLen(s string) string { return strconv.Itoa(len(s)) }

func TestSubscribeAsksForBothDirectionsAndReturnsTheSDP(t *testing.T) {
	n := newNG(t, map[string]string{"subscribe request": "d6:result2:ok3:sdp11:v=0 offered6:to-tag3:sube"})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}}
	sub, err := s.Subscribe(context.Background(), "call-1", []string{"ft", "tt"})
	if err != nil {
		t.Fatal(err)
	}
	if sub.SDP != "v=0 offered" || !strings.HasPrefix(sub.Tag, "osbcrec-s-") {
		t.Fatalf("%+v", sub)
	}
	req := n.requests()[0]
	for _, want := range []string{"call-id6:call-1", "from-tagsl2:ft2:tte"} {
		if !strings.Contains(req, want) {
			t.Fatalf("request lacks %q: %s", want, req)
		}
	}
}

func TestAnswerAndUnsubscribeNameTheSubscription(t *testing.T) {
	n := newNG(t, map[string]string{"subscribe answer": "d6:result2:oke", "unsubscribe": "d6:result2:oke"})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}}
	if err := s.Answer(context.Background(), "call-1", "sub", "v=0 answer"); err != nil {
		t.Fatal(err)
	}
	if err := s.Unsubscribe(context.Background(), "call-1", "sub"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(n.requests()[0], "5:flagsl10:asymmetrice") {
		t.Fatalf("the relay is not told to keep to the address of the answer: %s", n.requests()[0])
	}
	if len(n.requests()) != 2 || !strings.Contains(n.requests()[0], "to-tag3:sub") || !strings.Contains(n.requests()[1], "to-tag3:sub") {
		t.Fatalf("%v", n.requests())
	}
}

func TestARefusalOrAnAnswerWithoutSDPIsAnError(t *testing.T) {
	n := newNG(t, map[string]string{"subscribe request": "d6:result2:ok6:to-tag3:sube"}) // no sdp
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}}
	if _, err := s.Subscribe(context.Background(), "c", []string{"a"}); err == nil {
		t.Fatal("an answer with no sdp was accepted")
	}
	n2 := newNG(t, nil)
	s2 := &Subscriber{Client: &relay.Client{Addr: n2.addr}}
	if _, err := s2.Subscribe(context.Background(), "c", []string{"a"}); err == nil {
		t.Fatal("a refusal was accepted")
	}
	if _, err := s2.Subscribe(context.Background(), "", []string{"a"}); err == nil {
		t.Fatal("no call id accepted")
	}
	if _, err := s2.Subscribe(context.Background(), "c", nil); err == nil {
		t.Fatal("no tags accepted")
	}
}
