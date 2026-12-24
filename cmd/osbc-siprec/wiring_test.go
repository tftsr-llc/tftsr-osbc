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
	"strconv"
	"strings"
	"sync"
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
				answer = "d17:last redis updatei5e6:result2:ok4:tagsd2:ft" + side + "2:tt" + side + "ee"
			}
			_, _ = relay.WriteTo([]byte(cookie+" "+answer), from)
		}
	}()

	dir, err := os.MkdirTemp("/tmp", "osbc") // a unix socket's path is short
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "l")
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	item := func(v string) binrpc.Struct {
		return binrpc.Struct{{Name: "name", Value: "k"}, {Name: "value", Value: v}}
	}
	go func() {
		_ = siprec.ServeLookups(ctx, l, func(m string, a ...any) ([]any, error) {
			mu.Lock()
			defer mu.Unlock()
			switch m {
			case "htable.dump":
				var items binrpc.Struct
				for _, v := range list {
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
