// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func writeConfig(t *testing.T, port int, status string) string {
	t.Helper()
	dir := t.TempDir()
	c := siprec.ServiceConfig{Servers: []string{"192.0.2.20:5060"}, Control: "127.0.0.1:" + strconv.Itoa(port), NG: "127.0.0.1:22222",
		Lookup: filepath.Join(dir, "lookup.sock"), Local: "127.0.0.1:0", FromURI: "sip:siprec@127.0.0.1", Status: status}
	doc, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "osbc.json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckAcceptsAGoodFileAndRefusesABadOne(t *testing.T) {
	good := writeConfig(t, 8098, "")
	var out, errb bytes.Buffer
	if rc := realMain(context.Background(), []string{"check", "-config", good}, &out, &errb); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errb.String())
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte(`{"servers":[]}`), 0o600)
	if rc := realMain(context.Background(), []string{"check", "-config", bad}, &out, &errb); rc != 2 {
		t.Fatalf("a bad file: exit %d, want 2", rc)
	}
	for _, args := range [][]string{{}, {"run"}, {"check"}, {"run", "-config", good, "extra"}, {"-bogus"}} {
		if rc := realMain(context.Background(), args, &out, &errb); rc != 2 {
			t.Errorf("%v: exit %d, want 2", args, rc)
		}
	}
}

func TestTheServiceServesItsControlAndStopsWhenAsked(t *testing.T) {
	port := freePort(t)
	status := filepath.Join(t.TempDir(), "status.json")
	cfg := writeConfig(t, port, status)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"run", "-config", cfg}, &out, &errb) }()
	url := "http://127.0.0.1:" + strconv.Itoa(port) + "/v1/recordings"
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err = http.DefaultClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("the control interface does not answer: %v %s", err, errb.String())
	}
	var list []siprec.Status
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil || len(list) != 0 || resp.StatusCode != 200 {
		t.Fatalf("%d %v %v", resp.StatusCode, list, err)
	}
	_ = resp.Body.Close()
	// a call that is not there cannot be recorded (the helper is not running here: the answer is an error, not a hang)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(`{"call_id":"x"}`))
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode < 400 {
		t.Fatalf("a recording of a call nobody can find: %d", r2.StatusCode)
	}
	cancel()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("exit %d: %s", rc, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
	if _, err := os.Stat(status); err != nil {
		t.Fatalf("no status file: %v", err)
	}
	st, err := siprec.ReadStatus(status, time.Now())
	if err != nil || st.Stats.PortsMax != 24576 || st.Stats.Ports != 0 {
		t.Fatalf("%+v %v: recording may hold half of the relay's ports", st, err)
	}
}
