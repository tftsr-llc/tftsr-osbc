// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

func bstr(s string) string { return strconv.Itoa(len(s)) + ":" + s }

var (
	legTag  = regexp.MustCompile(`6:to-tag\d+:(osbcrec-[sc]-[0-9a-f]{8}-[0-9a-f]{16}(?:-[12])?)`)
	ofCall  = regexp.MustCompile(`7:call-id\d+:(old|new)`)
	ngOrder = regexp.MustCompile(`7:command\d+:(query|subscribe request|create|unsubscribe)`)
)

// The parts of the service are joined as they must be on a pair: a call of the first list is not asked for with the request that harms a restored session, and is
// described by the codecs the signalling kept; a call that came up later is; what the relay did not take away is asked for again; and an administrator's end takes
// away what the other node had begun.
func TestThePartsOfTheServiceAreJoined(t *testing.T) {
	defer func(a, b time.Duration) { sweepEvery, watchEvery = a, b }(sweepEvery, watchEvery)
	sweepEvery, watchEvery = 300*time.Millisecond, 50*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const oldCopy = "osbcrec-c-00000000-0011223344556677-1"

	var (
		mu   sync.Mutex
		seen []string // "<call> <command>[ <leg>]"
		list = []string{"ft old"}
	)
	relay, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	go func() {
		side := "d6:mediasld5:codec12:AMR-WB/160004:type5:audioee11:subscribersld3:tag" + bstr(oldCopy) + "4:type7:pub/subeee"
		buf := make([]byte, 65536)
		for {
			n, from, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			cookie, q, _ := strings.Cut(string(buf[:n]), " ")
			call, cmd := ofCall.FindStringSubmatch(q), ngOrder.FindStringSubmatch(q)
			if strings.Contains(q, "7:command10:statistics") {
				call, cmd = []string{"", "-"}, []string{"", "statistics"}
			}
			if call == nil || cmd == nil {
				continue
			}
			line := call[1] + " " + cmd[1]
			if m := legTag.FindStringSubmatch(q); m != nil {
				line += " " + m[1]
			}
			mu.Lock()
			seen = append(seen, line)
			mu.Unlock()
			answer := "d12:error-reason2:no6:result5:errore"
			if cmd[1] == "query" {
				// made well after the node became active, by a relay that has run for a day: the one of this node
				answer = fmt.Sprintf("d7:createdi%de17:last redis updatei5e6:result2:ok4:tagsd2:ft", time.Now().Add(time.Minute).Unix()) + side + "2:tt" + side + "ee"
			}
			if cmd[1] == "statistics" {
				answer = "d6:result2:ok10:statisticsd15:totalstatisticsd6:uptime5:86400eee"
			}
			_, _ = relay.WriteTo([]byte(cookie+" "+answer), from)
		}
	}()

	sock, dir := lookups(ctx, t, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(list)
	})

	port := freePort(t)
	c := siprec.ServiceConfig{Servers: []string{"192.0.2.20:5060"}, Control: "127.0.0.1:" + strconv.Itoa(port), NG: relay.LocalAddr().String(), Lookup: sock, Local: "127.0.0.1:0", FromURI: "sip:siprec@127.0.0.1", Pair: true}
	doc, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "c.json")
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"-config", cfg}, &out, &errb) }()

	until := func(what string, ok func(string) bool) {
		t.Helper()
		all := ""
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			mu.Lock()
			all = strings.Join(seen, "\n")
			mu.Unlock()
			if ok(all) {
				return
			}
		}
		t.Errorf("%s: the relay was sent\n%s", what, all)
	}
	until("a call of the first list (Pair, Fresh and Codecs)", func(s string) bool { return strings.Contains(s, "old create") })
	mu.Lock()
	if strings.Contains(strings.Join(seen, "\n"), "old subscribe request") {
		t.Error("a call that may have been taken over is asked for with the request that harms it")
	}
	list = append(list, "ft new")
	mu.Unlock()
	until("a call that came up later (Fresh)", func(s string) bool { return strings.Contains(s, "new subscribe request") })
	until("a leg that was not taken away (Flush)", func(s string) bool {
		m := regexp.MustCompile(`new unsubscribe (\S+)`).FindStringSubmatch(s)
		return m != nil && strings.Count(s, m[0]) >= 2
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("http://127.0.0.1:%d/v1/recordings/old", port), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway { // the relay refuses to take it away
		t.Errorf("the end of the recording: %d", resp.StatusCode)
	}
	until("the copy of the other node (EndCopies)", func(s string) bool { return strings.Contains(s, "old unsubscribe "+oldCopy) })
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("did not stop")
	}
}

// lookups is the lookup helper, over a signalling service that has the calls of the list ("<From-tag> <Call-ID>").
func lookups(ctx context.Context, t *testing.T, list func() []string) (sock, dir string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "osbc") // a unix socket's path is short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock = filepath.Join(dir, "l")
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	item := func(v string) binrpc.Struct {
		return binrpc.Struct{{Name: "name", Value: "k"}, {Name: "value", Value: v}}
	}
	go func() {
		_ = siprec.ServeLookups(ctx, l, func(m string, a ...any) ([]any, error) {
			switch m {
			case "htable.dump":
				var items binrpc.Struct
				for _, v := range list() {
					items = append(items, binrpc.Member{Value: item(v)})
				}
				return []any{items}, nil
			case "htable.get":
				return []any{binrpc.Struct{{Name: "item", Value: item("104 AMR-WB/16000")}}}, nil
			case "dlg.dlg_list":
				return []any{binrpc.Struct{{Name: "call-id", Value: a[0]}, {Name: "state", Value: int64(4)}, {Name: "from_uri", Value: "sip:a@b"}, {Name: "to_uri", Value: "sip:c@d"},
					{Name: "caller", Value: binrpc.Struct{{Name: "tag", Value: "ft"}}}, {Name: "callee", Value: binrpc.Struct{{Name: "tag", Value: "tt"}}}}}, nil
			}
			return nil, errors.New("not asked for")
		})
	}()
	return sock, dir
}

// journal is a buffer for writers that may outlive the service by a moment.
type journal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.Write(p)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.String()
}

// dialAt dials one server, whichever is asked for.
type dialAt struct {
	siprec.Dialer
	server string
}

func (d dialAt) Start(ctx context.Context, _ string, s siprec.Session) (siprec.Recording, error) {
	return d.Dialer.Start(ctx, d.server, s)
}

// A node of a pair that does not hold the address of the SBC is not the active one, whether it was told so or not: it asks the relay for nothing.
func TestANodeWithoutTheAddressRecordsNothing(t *testing.T) {
	defer func(a, b time.Duration) { sweepEvery, watchEvery = a, b }(sweepEvery, watchEvery)
	sweepEvery, watchEvery = 50*time.Millisecond, 50*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	sock, dir := lookups(ctx, t, func() []string { return []string{"ft old"} })
	c := siprec.ServiceConfig{Servers: []string{"192.0.2.20:5060"}, Control: "127.0.0.1:" + strconv.Itoa(freePort(t)), NG: relay.LocalAddr().String(), Lookup: sock, Local: "192.0.2.77:0", FromURI: "sip:siprec@192.0.2.77", Pair: true}
	doc, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "c.json")
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	var out, errb journal
	go func() { done <- realMain(ctx, []string{"-config", cfg}, &out, &errb) }()
	buf := make([]byte, 65536)
	_ = relay.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := relay.ReadFrom(buf); err == nil {
		t.Errorf("the relay was sent %s", buf[:n])
	}
	cancel()
	<-done
}

// The service asks the relay whether the calls use a codec that the recording server took, and lists one that does not.
func TestACallInACodecThatWasNotTakenIsListed(t *testing.T) {
	defer func(a, b, c time.Duration) { sweepEvery, watchEvery, copiesEvery = a, b, c }(sweepEvery, watchEvery, copiesEvery)
	sweepEvery, watchEvery, copiesEvery = 100*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var taken, byes, lists atomic.Int32
	var gone, again atomic.Bool // the relay has lost the copy; the call was recorded once more
	answering := func(answer func(msg string) string) string {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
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
				if a := answer(string(buf[:n])); a != "" {
					_, _ = pc.WriteTo([]byte(a), from)
				}
			}
		}()
		return pc.LocalAddr().String()
	}
	const head = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
	relay := answering(func(msg string) string {
		cookie, q, _ := strings.Cut(msg, " ")
		cmd := regexp.MustCompile(`7:command\d+:(query|statistics|subscribe request|subscribe answer|unsubscribe)`).FindStringSubmatch(q)
		switch {
		case cmd == nil:
			return ""
		case cmd[1] == "query":
			side := "d6:mediasld5:codec9:PCMA/80004:type5:audioeee"
			leg := ""
			if m := regexp.MustCompile(`8:from-tag\d+:(osbcrec-s-[0-9a-f-]{25})`).FindStringSubmatch(q); m != nil && !gone.Load() {
				leg = bstr(m[1]) + side
			}
			// made well after the node became active, by a relay that has run for a day: the one of this node
			return cookie + fmt.Sprintf(" d7:createdi%de17:last redis updatei5e6:result2:ok4:tagsd2:ft", time.Now().Add(time.Minute).Unix()) + side + leg + "2:tt" + side + "ee"
		case cmd[1] == "statistics":
			return cookie + " d6:result2:ok10:statisticsd15:totalstatisticsd6:uptime5:86400eee"
		case cmd[1] == "subscribe request":
			again.Store(again.Load() || gone.Load())
			gone.Store(false)
			offer := head + "m=audio 20000 RTP/AVP 0 8\r\na=sendonly\r\nm=audio 20002 RTP/AVP 0 8\r\na=sendonly\r\n"
			return cookie + " d6:result2:ok3:sdp" + bstr(offer) + "6:to-tag" + bstr(legTag.FindStringSubmatch(q)[1]) + "e"
		}
		if cmd[1] == "unsubscribe" {
			taken.Add(1)
		}
		return cookie + " d6:result2:oke"
	})
	recorder := answering(func(msg string) string {
		if strings.HasPrefix(msg, "ACK") {
			return ""
		}
		out, body := "SIP/2.0 200 OK\r\n", ""
		for _, l := range strings.Split(msg, "\r\n") {
			for _, name := range []string{"Via:", "From:", "Call-ID:", "CSeq:"} {
				if strings.HasPrefix(l, name) {
					out += l + "\r\n"
				}
			}
		}
		if strings.HasPrefix(msg, "BYE") {
			byes.Add(1)
		}
		if strings.HasPrefix(msg, "INVITE") {
			body = head + "m=audio 30000 RTP/AVP 0\r\na=recvonly\r\nm=audio 30002 RTP/AVP 0\r\na=recvonly\r\n"
			out += "Content-Type: application/sdp\r\n"
		}
		return out + "To: <sip:rec@127.0.0.1>;tag=r\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	})
	newDialer = func(c siprec.ServiceConfig, m siprec.Media, logf func(string, ...any)) (siprec.Dialer, error) {
		d, err := siprec.NewDialer(c, m, logf)
		return dialAt{d, recorder}, err
	}
	defer func() { newDialer = siprec.NewDialer }()
	sock, dir := lookups(ctx, t, func() []string {
		if lists.Add(1) == 1 {
			return nil
		}
		return []string{"ft own"} // set up while the node is active
	})
	port := freePort(t)
	c := siprec.ServiceConfig{Servers: []string{"192.0.2.20:5060"}, Control: "127.0.0.1:" + strconv.Itoa(port), NG: relay, Lookup: sock, Local: "127.0.0.1:0", FromURI: "sip:siprec@127.0.0.1", Pair: true}
	doc, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "c.json")
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	var out, errb journal
	go func() { done <- realMain(ctx, []string{"-config", cfg}, &out, &errb) }()
	client := siprec.ControlClient{Base: "http://" + c.Control}
	var list []siprec.Status
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if list, err = client.List(ctx); err == nil && len(list) == 1 && list[0].UnheardCodec != "" {
			break
		}
	}
	gone.Store(true)
	for end := time.Now().Add(8 * time.Second); !again.Load() && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if !again.Load() {
		t.Error("a recording that the relay has no copy for any more is not made again (CheckCopies)")
	}
	if err != nil || len(list) != 1 || !list[0].Recording || list[0].UnheardCodec != "PCMA/8000" {
		t.Errorf("%+v %v", list, err)
	}
	// the node becomes the standby: the session at the recording server ends, and the relay is not told
	time.Sleep(300 * time.Millisecond)
	unsubscribed, ended := taken.Load(), byes.Load()
	if unsubscribed == 0 {
		t.Error("the broken copy was not taken away")
	}
	if err := client.SetRole(ctx, true); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(8 * time.Second); byes.Load() == ended && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	time.Sleep(200 * time.Millisecond)
	if byes.Load() == ended || taken.Load() != unsubscribed {
		t.Errorf("as a standby: %d BYEs, %d copies taken away at the relay", byes.Load()-ended, taken.Load()-unsubscribed)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("did not stop")
	}
	if !strings.Contains(errb.String(), "uses the codec PCMA/8000") {
		t.Errorf("the journal: %s", errb.String())
	}
}
