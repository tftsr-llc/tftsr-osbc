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

func TestADownloadLeavesRoomForTheCalls(t *testing.T) {
	const size = 3 << 20
	start := time.Now()
	w := httptest.NewRecorder()
	Stream{ContentType: "application/octet-stream", Filename: "x.pcap", Size: size, Body: io.NopCloser(bytes.NewReader(make([]byte, size)))}.send(w)
	if d := time.Since(start); w.Body.Len() != size || d < size*time.Second/streamRate*8/10 {
		t.Errorf("%d bytes in %s", w.Body.Len(), d)
	}
}
