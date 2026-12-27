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
	for _, c := range []string{"<", "&", `"`, `\`, "a"} { // the longest a caller may choose, with what JSON writes as more than one byte
		if _, err := (LookupClient{Path: path}).Find(strings.Repeat(c, 1024)); !errors.Is(err, ErrNoCall) {
			t.Errorf("a Call-ID of 1024 times %s cannot be asked for: %v", c, err)
		}
	}
	before := len(asked())
	for _, id := range []string{"", "a b", "a\nb", strings.Repeat("a", 1100)} {
		if _, err := (LookupClient{Path: path}).Find(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
	if len(asked()) != before {
		t.Fatalf("asked %v", asked())
	}
}

func TestAHelperThatIsNotThereIsAnError(t *testing.T) {
	if _, err := (LookupClient{Path: "/nonexistent/sock"}).Find("c-1"); err == nil {
		t.Fatal("no helper, no error")
	}
}

// htableDump is a reply of htable.dump: a list of slots, each with its items.
func htableDump(values ...string) []any {
	var items binrpc.Struct
	for i, v := range values {
		items = append(items, binrpc.Member{Name: "", Value: binrpc.Struct{{Name: "name", Value: "k" + string(rune('a'+i))}, {Name: "value", Value: v}}})
	}
	return []any{binrpc.Struct{{Name: "slot", Value: binrpc.Struct{{Name: "entry", Value: items}}}}}
}

// The helper lists the Call-IDs the signalling service marked for recording, and asks it nothing but that one table.
func TestTheHelperListsTheCallsMarkedForRecording(t *testing.T) {
	var args [][]any
	path, asked := serve(t, func(m string, a ...any) ([]any, error) {
		args = append(args, append([]any{m}, a...))
		return htableDump("ft1 c-1", "ft2 c-2", "ft3 of three c-3", "ft4\xff c-4", "", "noblank"), nil
	})
	got, err := LookupClient{Path: path}.Pending(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range got {
		ids = append(ids, p.CallID+"/"+p.FromTag+map[bool]string{true: "!"}[p.Unusable])
	}
	if strings.Join(ids, ",") != "c-1/ft1,c-2/ft2,c-3/ft3 of three,c-4/ft4!,noblank/!" {
		t.Fatalf("ids %q (a call that cannot be asked for as it is listed is not left out: nobody would know that it is not recorded)", ids)
	}
	if len(asked()) != 1 || asked()[0] != "htable.dump" || len(args[0]) != 2 || args[0][1] != "recq" {
		t.Fatalf("asked %v %v", asked(), args)
	}
}

func TestAnUnreadablePendingListIsAnError(t *testing.T) {
	path, _ := serve(t, func(string, ...any) ([]any, error) { return nil, errors.New("down") })
	if _, err := (LookupClient{Path: path}).Pending(context.Background()); err == nil {
		t.Fatal("no error")
	}
}
