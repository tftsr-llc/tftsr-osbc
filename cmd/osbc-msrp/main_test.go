// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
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
	for _, args := range [][]string{{"-bogus"}, {"extra"}, {"-max-sessions", "0"}, {"-listen", ""}, {"-listen", "nonsense"}, {"-listen", "127.0.0.1:0"}, {"-listen", "192.0.2.10:2855,192.0.2.11:2856"}, {"-control", "127.0.0.1:0", "-listen", "127.0.0.1:2855"}} {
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

func writeConfig(t *testing.T, doc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "osbc.json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// laxParse reads the file without the rules of a real SBC (its fixed control address, service addresses): a test listens on loopback ports of its own.
func laxParse(t *testing.T) {
	t.Helper()
	was := parseConfig
	parseConfig = func(r io.Reader) (msrp.ServiceConfig, error) {
		var c msrp.ServiceConfig
		return c, json.NewDecoder(r).Decode(&c)
	}
	t.Cleanup(func() { parseConfig = was })
}

func TestAConfigurationFileIsServed(t *testing.T) {
	laxParse(t)
	ctl, data := freeAddr(t), freeAddr(t)
	p := writeConfig(t, `{"control":"`+ctl+`","listen":["`+data+`"],"max_sessions":5,"max_message_bytes":2048,"content_types":["text/plain"]}`)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"run", "-config", p}, &out, &errb) }()
	var code int
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+ctl+"/v1/stats", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			code = resp.StatusCode
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code != 200 {
		t.Fatalf("stats %d (%s)", code, errb.String())
	}
	stop()
	if rc := <-done; rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
}

func TestABadConfigurationFileIsExit2(t *testing.T) {
	var out, errb bytes.Buffer
	good := `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"]}`
	for name, args := range map[string][]string{
		"a missing file":            {"-config", filepath.Join(t.TempDir(), "none.json")},
		"an invalid document":       {"-config", writeConfig(t, `{"control":"192.0.2.1:8097","listen":["192.0.2.10:2855"]}`)},
		"an unknown field":          {"-config", writeConfig(t, `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"x":1}`)},
		"the file and another flag": {"-config", writeConfig(t, good), "-max-sessions", "5"},
		"the file and -listen":      {"-config", writeConfig(t, good), "-listen", "127.0.0.1:2855"},
	} {
		if rc := realMain(t.Context(), args, &out, &errb); rc != 2 {
			t.Errorf("%s: rc %d", name, rc)
		}
	}
}

// check is what the set-up script runs before it starts the relay on a file: the file is read as the relay reads it, and nothing is started.
func TestCheckReadsTheFileAndStartsNothing(t *testing.T) {
	var out, errb bytes.Buffer
	good := writeConfig(t, `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"]}`)
	if rc := realMain(t.Context(), []string{"check", "-config", good}, &out, &errb); rc != 0 {
		t.Errorf("a good file: rc %d %s", rc, errb.String())
	}
	for name, args := range map[string][]string{
		"a bad file":     {"check", "-config", writeConfig(t, `{"control":"192.0.2.1:8097","listen":["192.0.2.10:2855"]}`)},
		"no file":        {"check"},
		"a missing file": {"check", "-config", filepath.Join(t.TempDir(), "none")},
		"other options":  {"check", "-config", good, "-max-sessions", "5"},
		"an extra word":  {"check", "-config", good, "x"},
	} {
		if rc := realMain(t.Context(), args, &out, &errb); rc != 2 {
			t.Errorf("%s: rc %d", name, rc)
		}
	}
}

func TestDropInPrintsTheSocketUnitsListeners(t *testing.T) {
	var out, errb bytes.Buffer
	p := writeConfig(t, `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855","[2001:db8::10]:2855"]}`)
	if rc := realMain(t.Context(), []string{"dropin", "-config", p}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d %s", rc, errb.String())
	}
	if want := "[Socket]\nListenStream=192.0.2.10:2855\nListenStream=[2001:db8::10]:2855\nFreeBind=yes\n"; out.String() != want {
		t.Errorf("%q", out.String())
	}
	out.Reset()
	if rc := realMain(t.Context(), []string{"dropin", "-config", writeConfig(t, `{"control":"127.0.0.1:8097","listen":["0.0.0.0:2855"]}`)}, &out, &errb); rc != 2 || out.Len() != 0 {
		t.Errorf("a bad file: rc %d %q", rc, out.String())
	}
}

// The call interface knows the relay's port (the one of its listen addresses): without it every call would be refused 503, with it a call without headers is a
// bad request.
func TestTheCallInterfaceIsOnWithThePortOfTheListenAddresses(t *testing.T) {
	ctl, data := freeAddr(t), freeAddr(t)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"-control", ctl, "-listen", data}, &out, &errb) }()
	var code int
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+ctl+"/v1/calls", strings.NewReader("v=0\r\n"))
		req.Header.Set("Content-Type", "application/sdp")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			code = resp.StatusCode
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	<-done
	if code != http.StatusBadRequest {
		t.Fatalf("%d (%s)", code, errb.String())
	}
}
