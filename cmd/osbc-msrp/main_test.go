// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func TestTheControlAddressMustBeLoopback(t *testing.T) {
	var out, errb bytes.Buffer
	for _, a := range []string{"0.0.0.0:8097", "192.0.2.1:8097", "example.com:8097", "[::]:8097", "8097"} {
		if rc := realMain(t.Context(), []string{"-control", a, "-listen", "127.0.0.1:0"}, &out, &errb); rc != 2 {
			t.Fatalf("%s: rc %d", a, rc)
		}
	}
}

func TestBadArgumentsAreExit2(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{{"-bogus"}, {"extra"}, {"-max-sessions", "0"}, {"-listen", ""}, {"-listen", "nonsense"}, {"-listen", "127.0.0.1:0"}, {"-control", "127.0.0.1:0", "-listen", "127.0.0.1:2855"}} {
		if rc := realMain(t.Context(), args, &out, &errb); rc != 2 {
			t.Fatalf("%v: rc %d", args, rc)
		}
	}
}

func TestItServesTheControlInterfaceUntilStopped(t *testing.T) {
	ctl, data := freeAddr(t), freeAddr(t)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"-control", ctl, "-listen", data}, &out, &errb) }()
	var code int
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+ctl+"/v1/stats", nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			code = resp.StatusCode
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code != 200 {
		t.Fatalf("stats: %d (%s)", code, errb.String())
	}
	// the data port takes connections
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", data)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	stop()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("rc %d: %s", rc, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
	if strings.Contains(out.String()+errb.String(), "panic") {
		t.Fatal("panic")
	}
}
