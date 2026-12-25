// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

func TestTheFilesOfTheConsoleAreForAnAdministrator(t *testing.T) {
	d := spool.Files{Captures: t.TempDir(), Backups: t.TempDir(), Owner: os.Getuid()}
	h := newHarnessWith(t, func(x *Deps) { x.ConsoleFiles = d })
	const name = "osbc-capture-sbc-20261129-120000.pcap"
	data := bytes.Repeat([]byte("packet"), 100000)
	if err := os.WriteFile(filepath.Join(d.Captures, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(d.Captures, name), h.clk.now(), h.clk.now()); err != nil {
		t.Fatal(err)
	}
	admin := h.login("alice")
	for _, who := range []string{"vera", "oscar"} {
		tok := h.login(who)
		if a, b := h.do("GET", "/v1/console/files", tok, nil), h.do("GET", "/v1/console/files/"+name, tok, nil); a.status != 403 || b.status != 403 {
			t.Errorf("%s: %d %d", who, a.status, b.status)
		}
	}
	if r := h.do("GET", "/v1/console/files", admin, nil); r.status != 200 || !bytes.Contains(r.body, []byte(name)) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	r := h.do("GET", "/v1/console/files/"+name, admin, nil)
	if r.status != 200 || !bytes.Equal(r.body, data) {
		t.Fatalf("%d, %d bytes", r.status, len(r.body))
	}
	sum := sha256.Sum256(data)
	if rec := h.records(1)[0]; rec.Action != "console.files.download" || rec.Actor != "alice" || rec.Target != name || rec.Detail["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("%+v", rec)
	}
	for _, n := range []string{"osbc-capture-none-20261129-120000.pcap", "..%2Fauth.json", "x"} {
		if r := h.do("GET", "/v1/console/files/"+n, admin, nil); r.status != 404 {
			t.Errorf("%s: %d", n, r.status)
		}
	}
	h.srv.download.Lock()
	if r := h.do("GET", "/v1/console/files/"+name, admin, nil); r.status != 409 || r.errCode(t) != "busy" {
		t.Errorf("two at once: %d", r.status)
	}
	h.srv.download.Unlock()
	if r := h.do("GET", "/v1/console/files/"+name, admin, nil); r.status != 200 {
		t.Errorf("the next one: %d", r.status)
	}
}

// A capture holds what callers said: nobody takes one away without a record of it.
func TestNoFileOfTheConsoleLeavesTheSBCOffTheRecord(t *testing.T) {
	d := spool.Files{Captures: t.TempDir(), Backups: t.TempDir(), Owner: os.Getuid()}
	h := newHarnessWith(t, func(x *Deps) { x.ConsoleFiles = d })
	const capture, backup = "osbc-capture-sbc-20261129-120000.pcap", "osbc-backup-sbc-20261129-120000.osbc"
	for _, p := range []string{filepath.Join(d.Captures, capture), filepath.Join(d.Backups, backup)} {
		if err := os.WriteFile(p, []byte("packets"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, h.clk.now(), h.clk.now()); err != nil {
			t.Fatal(err)
		}
	}
	admin := h.login("alice")
	for _, n := range []string{capture, backup} {
		if r := h.do("GET", "/v1/console/files/"+n, admin, nil); r.status != 200 {
			t.Fatalf("%s: %d %s", n, r.status, r.body)
		}
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{capture, backup} {
		if r := h.do("GET", "/v1/console/files/"+n, admin, nil); r.status != 503 && r.status != 500 || bytes.Contains(r.body, []byte("packets")) {
			t.Errorf("%s: a download that cannot be recorded: %d %s", n, r.status, r.body)
		}
	}
}

func TestADownloadLeavesRoomForTheCalls(t *testing.T) {
	const size = 3 << 20
	start := time.Now()
	w := httptest.NewRecorder()
	Stream{ContentType: "application/octet-stream", Filename: "x.pcap", Size: size, Body: io.NopCloser(bytes.NewReader(make([]byte, size)))}.send(w, nil)
	if d := time.Since(start); w.Body.Len() != size || d < size*time.Second/streamRate*8/10 {
		t.Errorf("%d bytes in %s", w.Body.Len(), d)
	}
}

// A session that ends, and a role that is lowered, end a download that runs.
func TestADownloadEndsWithTheRightToIt(t *testing.T) {
	old := streamCheck
	streamCheck = 100 * time.Millisecond
	t.Cleanup(func() { streamCheck = old })
	d := spool.Files{Captures: t.TempDir(), Backups: t.TempDir(), Owner: os.Getuid()}
	const name, size = "osbc-capture-sbc-20261129-120000.pcap", 30 << 20
	for what, end := range map[string]func(h *harness, tok string) int{
		"logout": func(h *harness, tok string) int { return h.do("POST", "/v1/logout", tok, nil).status },
		"a lower role": func(h *harness, _ string) int {
			return h.do("PATCH", "/v1/users/bob", h.login("alice"), UserPatchRequest{Role: "viewer"}).status
		},
	} {
		t.Run(what, func(t *testing.T) {
			h := newHarnessWith(t, func(x *Deps) { x.ConsoleFiles = d })
			if err := os.WriteFile(filepath.Join(d.Captures, name), make([]byte, size), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(filepath.Join(d.Captures, name), h.clk.now(), h.clk.now()); err != nil {
				t.Fatal(err)
			}
			h.user("bob", auth.RoleAdmin)
			tok := h.login("bob")
			got := make(chan int, 1)
			go func() { got <- len(h.do("GET", "/v1/console/files/"+name, tok, nil).body) }()
			time.Sleep(500 * time.Millisecond)
			if st := end(h, tok); st/100 != 2 {
				t.Fatal(st)
			}
			if n := <-got; n == 0 || n >= size/2 {
				t.Errorf("%d of %d bytes", n, size)
			}
		})
	}
}

func TestALinkIsNoFileOfTheConsole(t *testing.T) {
	d := spool.Files{Captures: t.TempDir(), Backups: t.TempDir(), Owner: os.Getuid()}
	h := newHarnessWith(t, func(x *Deps) { x.ConsoleFiles = d })
	tok := h.login("alice")
	if err := os.Symlink("/etc/passwd", filepath.Join(d.Captures, "osbc-capture-link-20261129-120000.pcap")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d.Captures, "osbc-capture-dir-20261129-120000.pcap"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.Captures, "osbc-backup-x-20261129-120000.osbc"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"osbc-capture-link-20261129-120000.pcap", "osbc-capture-dir-20261129-120000.pcap", "osbc-backup-x-20261129-120000.osbc", "osbc-capture-a-20261129-120000.pcap%00", "osbc-capture-a%2F..%2Fx-20261129-120000.pcap",
		"osbc-capture-x-20261129-120000.pcap%0a", "osbc-capture-x-20261129-120000.pcap.part"} {
		if r := h.do("GET", "/v1/console/files/"+n, tok, nil); r.status != 404 {
			t.Errorf("%s: %d", n, r.status)
		}
	}
}
