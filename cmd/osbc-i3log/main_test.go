// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// writeConfig writes a valid configuration with an i3_logging section that needs no files, after change.
func writeConfig(t *testing.T, change func(*config.Config)) string {
	t.Helper()
	c, err := config.Parse(strings.NewReader(`{"listen":{"address":"192.0.2.1","udp_port":5060,"tcp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:2223","media_addresses":["192.0.2.1"]},
		"trunks":[{"name":"psap","host":"192.0.2.2","port":5060,"transport":"udp"}],"routes":[{"name":"r","prefix":"9","trunk":"psap"}],
		"timers":{"ring_seconds":180,"max_call_seconds":14400},
		"emergency":{},
		"i3_logging":{"element_id":"sbc1.example.com","agency_id":"county.example.org","insecure_http":true,"single_server_ok":true,
		"servers":[{"url":"http://192.0.2.10/i3"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&c)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "osbc.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	rc := realMain(context.Background(), args, &out, &out)
	return rc, out.String()
}

func notRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 1000 }
	t.Cleanup(func() { geteuid = old })
}

func TestCheckSaysTheConfigurationIsValid(t *testing.T) {
	if rc, out := run(t, "check", "-config", writeConfig(t, nil)); rc != 0 || !strings.Contains(out, "valid") {
		t.Errorf("rc %d %q", rc, out)
	}
}

func TestWithoutTheSectionThereIsNothingToDo(t *testing.T) {
	if rc, out := run(t, "-config", writeConfig(t, func(c *config.Config) { c.I3Logging = nil })); rc != 0 || !strings.Contains(out, "nothing to do") {
		t.Errorf("rc %d %q", rc, out)
	}
}

func TestMistakesExitWith2(t *testing.T) {
	notRoot(t)
	good := writeConfig(t, nil)
	for name, args := range map[string][]string{
		"unknown flag":   {"-nope"},
		"extra argument": {"check", "-config", good, "x"},
		"no file":        {"-config", "/nonexistent"},
		"invalid":        {"-config", writeConfig(t, func(c *config.Config) { c.I3Logging.ElementID = "" })},
		"not loopback":   {"-config", good, "-listen", "0.0.0.0:8097"},
		"a name":         {"-config", good, "-listen", "localhost:8097"},
		"missing TLS files": {"check", "-config", writeConfig(t, func(c *config.Config) {
			c.TLSContexts = []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/ca.pem", CertificateFile: "/etc/osbc/tls/a.crt", PrivateKeyFile: "/etc/osbc/tls/a.key"}}
			c.I3Logging.TLSContext, c.I3Logging.InsecureHTTP = "logs", false
			c.I3Logging.Servers[0].URL = "https://192.0.2.10/i3"
		}), "-tls-dir", t.TempDir()},
	} {
		if rc, out := run(t, args...); rc != 2 {
			t.Errorf("%s: rc %d %q", name, rc, out)
		}
	}
}

func TestItDoesNotRunAsRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = old })
	if rc, out := run(t, "-config", writeConfig(t, nil), "-listen", "127.0.0.1:0", "-no-socket-unit"); rc != 1 || !strings.Contains(out, "root") {
		t.Errorf("rc %d %q", rc, out)
	}
}

type buffer struct {
	ready chan string
}

func (b buffer) Write(p []byte) (int, error) {
	if _, a, ok := strings.Cut(string(p), "listening on "); ok {
		b.ready <- strings.TrimSpace(a)
	}
	return len(p), nil
}

func TestRunServesUntilItIsStopped(t *testing.T) {
	notRoot(t)
	dir := t.TempDir()
	status := filepath.Join(dir, "status.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := buffer{ready: make(chan string, 1)}
	done := make(chan int, 1)
	config := writeConfig(t, nil)
	go func() {
		done <- realMain(ctx, []string{"run", "-config", config, "-spool", filepath.Join(dir, "spool"), "-status", status, "-listen", "127.0.0.1:0", "-no-socket-unit"}, out, out)
	}()
	select {
	case a := <-out.ready:
		c, err := net.Dial("udp", a) //nolint:noctx // test
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	case rc := <-done:
		t.Fatalf("ended with %d", rc)
	case <-time.After(10 * time.Second):
		t.Fatal("not listening")
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(status); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no status file")
		}
	}
	cancel()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Errorf("rc %d", rc)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
}

// Without a socket unit any local user could take the port while the service is down and receive the copies: it opens none itself unless told to (a lab).
func TestWithoutASocketUnitItDoesNotListen(t *testing.T) {
	notRoot(t)
	t.Setenv("LISTEN_PID", "")
	rc, out := run(t, "run", "-config", writeConfig(t, nil), "-spool", t.TempDir(), "-listen", "127.0.0.1:0")
	if rc != 2 || !strings.Contains(out, "socket unit") {
		t.Errorf("rc %d %q", rc, out)
	}
}
