// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// serve runs the helper on a unix socket in a temporary directory and returns the socket's path, and the methods the signalling service was asked.
func serve(t *testing.T, rpc binrpc.RPC) (string, func() []string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "dl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []string
	wrapped := func(m string, a ...any) ([]any, error) {
		mu.Lock()
		asked = append(asked, m)
		mu.Unlock()
		return rpc(m, a...)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ServeLookups(ctx, l, wrapped) }()
	return path, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

func TestTheHelperAnswersForACall(t *testing.T) {
	path, asked := serve(t, rpcOf(dlg("c-1", 4, "ft", "tt")))
	r, err := LookupClient{Path: path}.Find("c-1")
	if err != nil {
		t.Fatal(err)
	}
	if r.CallID != "c-1" || r.FromTag != "ft" || r.ToTag != "tt" || r.Caller == "" {
		t.Fatalf("%+v", r)
	}
	if len(asked()) != 1 || asked()[0] != "dlg.dlg_list" {
		t.Fatalf("the helper asked the signalling service %v", asked())
	}
}

func TestTheHelperSaysWhenThereIsNoSuchCall(t *testing.T) {
	path, _ := serve(t, rpcOf())
	if _, err := (LookupClient{Path: path}).Find("c-1"); !errors.Is(err, ErrNoCall) {
		t.Fatalf("%v", err)
	}
}

func TestTheHelperAsksNothingButOneDialogList(t *testing.T) {
	path, asked := serve(t, rpcOf())
	// whatever a client writes, only the one call is asked for, by dlg.dlg_list
	for _, in := range []string{
		"{\"call_id\":\"c-1\",\"method\":\"core.kill\"}\n",
		"{\"call_id\":\"c-1 core.kill\"}\n",
		"core.kill\n",
		strings.Repeat("a", 5000) + "\n",
		"{\"call_id\":\"c-1\"}{\"call_id\":\"c-2\"}\n",
		"",
	} {
		c, err := (&net.Dialer{}).DialContext(context.Background(), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte(in))
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		_ = c.Close()
		if strings.Contains(string(buf[:n]), `"call_id":"c-1"`) && strings.Contains(in, "core.kill") {
			t.Errorf("%q was answered as a lookup: %s", in, buf[:n])
		}
	}
	for _, m := range asked() {
		if m != "dlg.dlg_list" {
			t.Fatalf("the signalling service was asked %q", m)
		}
	}
}

func TestTheClientRefusesALongOrUnsafeCallID(t *testing.T) {
	path, asked := serve(t, rpcOf())
	for _, id := range []string{"", "a b", "a\nb", strings.Repeat("a", 300)} {
		if _, err := (LookupClient{Path: path}).Find(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
	if len(asked()) != 0 {
		t.Fatalf("asked %v", asked())
	}
}

func TestAHelperThatIsNotThereIsAnError(t *testing.T) {
	if _, err := (LookupClient{Path: "/nonexistent/sock"}).Find("c-1"); err == nil {
		t.Fatal("no helper, no error")
	}
}
