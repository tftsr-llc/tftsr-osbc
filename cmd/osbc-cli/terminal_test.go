// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux || darwin

package main

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ptytest"
)

const envServer = "OSBC_TEST_CLI_SERVER"

// The program of the test with a terminal is this test itself, started once more.
func TestTheProgramOfTheTerminalTest(t *testing.T) {
	server := os.Getenv(envServer)
	if server == "" {
		t.Skip("only for the test with a terminal")
	}
	dir := os.Getenv("OSBC_TEST_CLI_DIR")
	os.Exit(run(context.Background(), []string{"-server", server, "-ca", filepath.Join(dir, "ca.pem"), "-session", filepath.Join(dir, "session"), "-no-history"},
		os.Stdin, os.Stdout, os.Stderr, func(string) string { return "" }, true, nil))
}

// What was pasted behind a yes or a password is no command.
func TestAtATerminalNothingBehindAnAnswerIsACommand(t *testing.T) {
	const tail = "rollback 7\r"
	for _, c := range []struct {
		name, line, question string
		answers              []string
		late                 bool
		want                 []string
	}{
		{"yes", "commit", "yes to go on", []string{"yes\r" + tail}, false, nil},
		{"yes, and it comes late", "commit", "yes to go on", []string{"yes\r", tail}, true, []string{"POST /v1/config/commit"}},
		{"a password", "login alice", "Password: ", []string{"S3cretPw\r" + tail}, false, nil},
		{"a password, and it comes late", "login alice", "Password: ", []string{"S3cretPw\r", tail}, true, []string{"POST /v1/login"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			var mu sync.Mutex
			var posts []string
			got := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(posts) }
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					mu.Lock()
					posts = append(posts, r.Method+" "+r.URL.Path)
					mu.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"token":"t","role":"admin","config":{},"revision":1,"present":true}`)
			}))
			defer ts.Close()
			if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestTheProgramOfTheTerminalTest$") //nolint:gosec,noctx // this test itself
			cmd.Env = append(os.Environ(), envServer+"="+ts.URL, "OSBC_TEST_CLI_DIR="+dir)
			p := ptytest.Start(t, cmd)
			enter := func(line, until string) {
				p.Send(line)
				var last time.Time
				n := strings.Count(p.Screen(), until)
				p.Until(line+" shows "+until, func() bool {
					if time.Since(last) > 2*time.Second {
						time.Sleep(300 * time.Millisecond)
						p.Send("\r")
						last = time.Now()
					}
					return strings.Count(p.Screen(), until) > n
				})
			}
			p.Shows("osbc# ", 1)
			if c.line == "commit" {
				enter("configure", "(config)# ")
			}
			enter(c.line, c.question)
			p.Send(c.answers[0])
			if !c.late {
				p.Shows("cancelled", 1)
			} else {
				p.Until("the answer is taken", func() bool { return len(got()) > 0 })
				time.Sleep(500 * time.Millisecond)
				p.Send(c.answers[1])
				p.Shows("the rest of what was pasted", 1)
			}
			time.Sleep(300 * time.Millisecond)
			if g := got(); !slices.Equal(g, c.want) || strings.Contains(p.Screen(), "Version 7") {
				t.Errorf("%q, want %q", g, c.want)
			}
		})
	}
}
