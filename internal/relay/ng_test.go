// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBencodeEncodesDictionariesWithSortedKeys(t *testing.T) {
	got, err := encode(map[string]any{"command": "list", "limit": int64(10), "flags": []any{"a", "bc"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "d7:command4:list5:flagsl1:a2:bce5:limiti10ee"
	if string(got) != want {
		t.Fatalf("%s, want %s", got, want)
	}
}

func TestBencodeDecodesWhatTheRelayAnswers(t *testing.T) {
	v, rest, err := decode([]byte("d5:callsl4:abcd2:xye6:result2:oke"))
	if err != nil || len(rest) != 0 {
		t.Fatalf("%v %q", err, rest)
	}
	m := v.(map[string]any)
	calls := m["calls"].([]any)
	if len(calls) != 2 || calls[0] != "abcd" || m["result"] != "ok" {
		t.Fatalf("%v", m)
	}
	n, _, err := decode([]byte("i-12e"))
	if err != nil || n != int64(-12) {
		t.Fatalf("%v %v", n, err)
	}
}

func TestBencodeRefusesWhatIsNotWellFormedAndWhatIsTooDeepOrLarge(t *testing.T) {
	for _, in := range []string{"", "d", "d3:abc", "i12", "ie", "i-0e", "i01e", "5:ab", "-1:a", "x", "d1:ai1e1:ai2ee", strings.Repeat("l", 200) + strings.Repeat("e", 200), "99999999999999999999:a"} {
		if _, _, err := decode([]byte(in)); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

// answerer is a relay that answers each request with a fixed document, after echoing the cookie.
func answerer(t *testing.T, reply string) string {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			cookie, _, _ := strings.Cut(string(buf[:n]), " ")
			_, _ = pc.WriteTo([]byte(cookie+" "+reply), from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestAClientSendsACommandAndReadsTheAnswerToItsCookie(t *testing.T) {
	addr := answerer(t, "d5:callsl4:abcde6:result2:oke")
	c := &Client{Addr: addr, Timeout: 2 * time.Second}
	got, err := c.Do(context.Background(), map[string]any{"command": "list", "limit": int64(100)})
	if err != nil {
		t.Fatal(err)
	}
	if got["result"] != "ok" || len(got["calls"].([]any)) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestAnErrorAnswerOfTheRelayIsAnError(t *testing.T) {
	addr := answerer(t, "d12:error-reason15:Unknown call-id6:result5:errore")
	c := &Client{Addr: addr, Timeout: 2 * time.Second}
	_, err := c.Do(context.Background(), map[string]any{"command": "query", "call-id": "x"})
	if err == nil || !strings.Contains(err.Error(), "Unknown call-id") {
		t.Fatalf("%v", err)
	}
}

func TestAnAnswerWithAnotherCookieIsNotTakenAndTheCallTimesOut(t *testing.T) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 65536)
		_, from, _ := pc.ReadFrom(buf)
		_, _ = pc.WriteTo([]byte("other d6:result2:oke"), from)
	}()
	c := &Client{Addr: pc.LocalAddr().String(), Timeout: 300 * time.Millisecond}
	if _, err := c.Do(context.Background(), map[string]any{"command": "ping"}); err == nil {
		t.Fatal("an answer to another request was taken")
	}
}

func TestTheClientOnlyTalksToTheLoopback(t *testing.T) {
	for _, a := range []string{"192.0.2.5:22222", "example.com:22222", "0.0.0.0:22222", "[::2]:22222"} {
		if err := (&Client{Addr: a}).Check(); err == nil {
			t.Errorf("%s: the ng protocol has no authentication, and a request to an address outside the host was allowed", a)
		}
	}
	for _, a := range []string{"127.0.0.1:22222", "127.1.2.3:2222", "[::1]:22222"} {
		if err := (&Client{Addr: a}).Check(); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// tcpAnswerer is a relay's TCP control port: it reads one netstring, answers with another that starts with the same cookie.
func tcpAnswerer(t *testing.T, reply string) string {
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
				buf := make([]byte, 65536)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				head, body, _ := strings.Cut(string(buf[:n]), ":")
				cookie, _, _ := strings.Cut(body, " ")
				// as the real relay does: the number is that of the REQUEST, and there is no closing comma
				out := []byte(head + ":" + cookie + " " + reply)
				for len(out) > 0 { // in small pieces: the answer arrives as it does on a socket
					k := min(len(out), 7000)
					_, _ = c.Write(out[:k])
					out = out[k:]
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestTheTCPClientReadsAnswersLargerThanADatagramWhateverTheNumberInFrontOfThem(t *testing.T) {
	var calls strings.Builder
	calls.WriteString("d5:callsl")
	for i := 0; i < 3000; i++ {
		id := "call-number-" + strconv.Itoa(i) + "-aaaaaaaaaaaaaaaaaaaaaaaa@host.example.org"
		calls.WriteString(strconv.Itoa(len(id)) + ":" + id)
	}
	calls.WriteString("e6:result2:oke")
	if calls.Len() < 150000 {
		t.Fatalf("the answer is %d bytes, not more than a datagram", calls.Len())
	}
	c := &Client{Addr: tcpAnswerer(t, calls.String()), TCP: true, Timeout: 5 * time.Second}
	got, err := c.Do(context.Background(), map[string]any{"command": "list", "limit": int64(10000)})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got["calls"].([]any)); n != 3000 {
		t.Fatalf("%d sessions", n)
	}
}

func TestTheTCPClientRefusesAnswersThatAreNotWhatItAsked(t *testing.T) {
	for name, wire := range map[string]string{
		"no number":       "abc",
		"no colon":        "12345",
		"another cookie":  "5:other d6:result2:oke",
		"cut short":       "5:%s d5:callsl4:ab",
		"data after":      "5:%s d6:result2:okeXX",
		"not bencode":     "5:%s hello world",
		"an error answer": "5:%s d12:error-reason3:bad6:result5:errore",
	} {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			n, _ := c.Read(buf)
			_, body, _ := strings.Cut(string(buf[:n]), ":")
			cookie, _, _ := strings.Cut(body, " ")
			_, _ = c.Write([]byte(strings.ReplaceAll(wire, "%s", cookie)))
			_ = c.Close()
		}()
		c := &Client{Addr: l.Addr().String(), TCP: true, Timeout: time.Second}
		if _, err := c.Do(context.Background(), map[string]any{"command": "ping"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		_ = l.Close()
	}
}

func TestTheTCPClientTakesAnAnswerFramedAsANetstringToo(t *testing.T) {
	// a relay whose framing was fixed: the length is that of the answer and a comma closes it
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		_, body, _ := strings.Cut(string(buf[:n]), ":")
		cookie, _, _ := strings.Cut(body, " ")
		payload := cookie + " d6:result2:oke"
		_, _ = c.Write([]byte(strconv.Itoa(len(payload)) + ":" + payload + ","))
	}()
	c := &Client{Addr: l.Addr().String(), TCP: true, Timeout: time.Second}
	if _, err := c.Do(context.Background(), map[string]any{"command": "ping"}); err != nil {
		t.Fatal(err)
	}
}

// The answer is one of the relay itself (mr26.3.1.5), without most of its numbers.
func TestTheRelaySaysHowLongItRuns(t *testing.T) {
	for answer, want := range map[string]time.Duration{
		"d10:statisticsd17:currentstatisticsd11:sessionsowni0ee15:totalstatisticsd6:uptime3:12615:managedsessionsi0eee6:result2:oke": 126 * time.Second,
		"d10:statisticsd15:totalstatisticsd6:uptimei7eee6:result2:oke":                                                               7 * time.Second,
		"d10:statisticsd15:totalstatisticsd6:uptime1:xee6:result2:oke":                                                               -1,
		"d6:result2:oke": -1,
	} {
		addr := answerer(t, answer)
		c := &Client{Addr: addr}
		if got, err := c.Uptime(t.Context()); (err != nil) != (want < 0) || err == nil && got != want {
			t.Errorf("%s: %v, %v", answer, got, err)
		}
	}
}
