// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/logfwd"
)

type collector struct {
	mu    sync.Mutex
	auth  []string
	paths []string
	body  [][]byte
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	c.mu.Lock()
	c.auth, c.paths, c.body = append(c.auth, r.Header.Get("Authorization")), append(c.paths, r.URL.Path), append(c.body, b)
	c.mu.Unlock()
	_, _ = w.Write([]byte("{}"))
}

func writeFile(t *testing.T, p, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// safeBuf is a bytes.Buffer that the running program may write while the test reads it.
type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// asUID makes the program see the given effective uid, whoever runs the tests (CI runs them as root).
func asUID(t *testing.T, uid int) {
	t.Helper()
	old := geteuid
	geteuid = func() int { return uid }
	t.Cleanup(func() { geteuid = old })
}

func TestItRefusesToRunAsRoot(t *testing.T) {
	asUID(t, 0)
	d := t.TempDir()
	cfg := writeFile(t, filepath.Join(d, "logship.json"), `{"url":"https://collector.example:4318"}`, 0o640)
	var stderr safeBuf
	if rc := realMain(context.Background(), []string{"run", "-config", cfg, "-state", d}, io.Discard, &stderr, logfwd.Options{}); rc != 1 || !strings.Contains(stderr.String(), "does not run as root") {
		t.Errorf("rc %d, stderr %q", rc, stderr.String())
	}
}

// The whole program against a local TLS collector and a fake journalctl: the request arrives over HTTPS with the token, the entries are in it, and the
// position is saved.
func TestItShipsTheJournalToATLSCollector(t *testing.T) {
	asUID(t, 1000)
	c := &collector{}
	srv := httptest.NewTLSServer(c)
	defer srv.Close()
	d := t.TempDir()
	ca := writeFile(t, filepath.Join(d, "ca.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})), 0o644)
	tok := writeFile(t, filepath.Join(d, "token"), "s3cret-token\n", 0o600)
	cfg := writeFile(t, filepath.Join(d, "logship.json"), `{"url":"`+srv.URL+`/otlp","ca_file":"`+ca+`","bearer_file":"`+tok+`","from_start":true,"batch_seconds":1}`, 0o640)
	line, _ := json.Marshal(map[string]any{"__CURSOR": "s=a;i=1", "__REALTIME_TIMESTAMP": "1765000000000001", "PRIORITY": "3", "MESSAGE": "rtpengine died", "_SYSTEMD_UNIT": "rtpengine.service"})
	data := writeFile(t, filepath.Join(d, "journal"), string(line)+"\n", 0o600)
	jctl := writeFile(t, filepath.Join(d, "journalctl"), "#!/bin/sh\ncat '"+data+"'\nexit 0\n", 0o700)
	state := filepath.Join(d, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stderr safeBuf
	done := make(chan int, 1)
	go func() {
		done <- realMain(ctx, []string{"run", "-config", cfg, "-state", state}, io.Discard, &stderr, logfwd.Options{Journalctl: jctl, MinBackoff: 5 * time.Millisecond})
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.mu.Lock()
		n := len(c.body)
		c.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nothing arrived; stderr:\n%s", stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// the position is saved after the request has been answered, so it can come a moment after the body: stopping at once would lose it
	for {
		if b, _ := os.ReadFile(filepath.Join(state, "cursor")); strings.TrimSpace(string(b)) == "s=a;i=1" { //nolint:gosec // a test path
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the position was not saved; stderr:\n%s", stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if rc := <-done; rc != 0 {
		t.Errorf("exit %d: %s", rc, stderr.String())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paths[0] != "/otlp/v1/logs" || c.auth[0] != "Bearer s3cret-token" || !strings.Contains(string(c.body[0]), "rtpengine died") || !strings.Contains(string(c.body[0]), "rtpengine.service") {
		t.Errorf("%v %v %s", c.paths, c.auth, c.body[0])
	}
	if strings.Contains(stderr.String(), "s3cret-token") || strings.Contains(stderr.String(), "rtpengine died") {
		t.Errorf("stderr holds a secret or a message:\n%s", stderr.String())
	}
	if b, _ := os.ReadFile(filepath.Join(state, "cursor")); strings.TrimSpace(string(b)) != "s=a;i=1" { //nolint:gosec // a test path
		t.Errorf("cursor %q", b)
	}
}

func TestACollectorWithAnUnknownCertificateIsNotTrusted(t *testing.T) {
	asUID(t, 1000)
	c := &collector{}
	srv := httptest.NewTLSServer(c)
	defer srv.Close()
	d := t.TempDir()
	cfg := writeFile(t, filepath.Join(d, "logship.json"), `{"url":"`+srv.URL+`","from_start":true}`, 0o640) // no ca_file: the system's authorities do not know the test server
	line, _ := json.Marshal(map[string]any{"__CURSOR": "s=a;i=1", "__REALTIME_TIMESTAMP": "1765000000000001", "MESSAGE": "x"})
	data := writeFile(t, filepath.Join(d, "journal"), string(line)+"\n", 0o600)
	jctl := writeFile(t, filepath.Join(d, "journalctl"), "#!/bin/sh\ncat '"+data+"'\nexit 0\n", 0o700)
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	var stderr safeBuf
	_ = realMain(ctx, []string{"run", "-config", cfg, "-state", d}, io.Discard, &stderr, logfwd.Options{Journalctl: jctl, MinBackoff: 5 * time.Millisecond})
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.body) != 0 {
		t.Error("entries went to a collector whose certificate is not trusted")
	}
	if _, err := os.Stat(filepath.Join(d, "cursor")); err == nil {
		t.Error("the position moved without a delivery")
	}
}

func TestCheckAndTheExitCodes(t *testing.T) {
	d := t.TempDir()
	good := writeFile(t, filepath.Join(d, "good.json"), `{"url":"https://collector.example:4318"}`, 0o640)
	bad := writeFile(t, filepath.Join(d, "bad.json"), `{"url":"https://c","nope":1}`, 0o640)
	for _, tc := range []struct {
		args []string
		rc   int
	}{
		{[]string{"check", "-config", good}, 0},
		{[]string{"check", "-config", bad}, 1},
		{[]string{"check", "-config", filepath.Join(d, "absent.json")}, 1},
		{[]string{"run", "-config", filepath.Join(d, "absent.json"), "-state", d}, 1},
		{[]string{"frobnicate"}, 2},
		{[]string{"check", "-config", good, "extra"}, 2},
	} {
		var stderr, stdout bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if rc := realMain(ctx, tc.args, &stdout, &stderr, logfwd.Options{}); rc != tc.rc {
			t.Errorf("%v: exit %d, want %d (%s)", tc.args, rc, tc.rc, stderr.String())
		}
		cancel()
	}
}
