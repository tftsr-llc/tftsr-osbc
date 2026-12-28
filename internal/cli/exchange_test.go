// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
)

func baseCfg(port int) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: port, Transport: "udp", MediaFromSIP: true}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
	}
}

// commitBase makes baseCfg(5060) the running configuration, as a user would.
func commitBase(t *testing.T, s *Shell) {
	t.Helper()
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set listen.tcp_port 5060",
		"set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`, "commit", "exit")
}

// noCandidate checks that the server holds no candidate.
func noCandidate(t *testing.T, s *Shell, out *bytes.Buffer) {
	t.Helper()
	out.Reset()
	run(t, s, "show config candidate")
	if !strings.Contains(out.String(), "no candidate") {
		t.Errorf("a candidate is stored: %q", out)
	}
	out.Reset()
}

func writeDoc(t *testing.T, c config.Config, sections ...string) string {
	t.Helper()
	b, err := configdoc.Export(c, sections, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExportWritesTheRunningConfigurationToAPrivateNewFile(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	f := filepath.Join(t.TempDir(), "backup.json")
	out.Reset()
	run(t, s, "config export "+f)
	fi, err := os.Lstat(f)
	if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("%v %v", fi, err)
	}
	raw, _ := os.ReadFile(f) //nolint:gosec // test path
	res, err := configdoc.Import(raw, config.Config{}, configdoc.ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.Trunks[0].Host != "203.0.113.5" {
		t.Fatalf("the file is not an export of the running configuration: %v\n%s", err, raw)
	}
	if !strings.Contains(out.String(), "running configuration") || !strings.Contains(out.String(), f) {
		t.Errorf("%q", out)
	}
	fails(t, s, "config export "+f, "exists")                     // never over an existing file
	if after, _ := os.ReadFile(f); string(after) != string(raw) { //nolint:gosec // test path
		t.Error("an existing file was changed")
	}
}

func TestExportRefusesALinkAndAMissingDirectoryAndLeavesNoPartialFile(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	commitBase(t, s)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(t.Context(), "config export "+link); err == nil {
		t.Error("a symbolic link was written through")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" { //nolint:gosec // test path
		t.Error("the link's target was changed")
	}
	if err := s.Exec(t.Context(), "config export "+filepath.Join(dir, "no", "such", "dir.json")); err == nil {
		t.Error("a missing directory")
	}
	// a refusal by the server (an unknown section) leaves no file behind
	f := filepath.Join(dir, "x.json")
	fails(t, s, "config export "+f+" nope", "section")
	if _, err := os.Lstat(f); err == nil {
		t.Error("a failed export left a file")
	}
}

func TestExportOfTheCandidateAndOfChosenSections(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	f := filepath.Join(t.TempDir(), "c.json")
	fails(t, s, "config export "+f+" candidate", "no candidate")
	run(t, s, "configure", "set trunks[name=carrier-a].port 5077", "save", "exit")
	run(t, s, "config export "+f+" candidate trunks,routes")
	raw, _ := os.ReadFile(f) //nolint:gosec // test path
	if !strings.Contains(string(raw), "5077") || strings.Contains(string(raw), `"listen"`) {
		t.Errorf("%s", raw)
	}
	out.Reset()
	run(t, s, "config export - running timers")
	if !strings.Contains(out.String(), `"timers"`) || strings.Contains(out.String(), `"trunks"`) {
		t.Errorf("a dash prints the document: %q", out)
	}
	fails(t, s, "config export", "usage")
	fails(t, s, "config export a b c d", "usage")
	fails(t, s, "config export "+f+"2 sideways", "")
}

func TestImportDryRunShowsTheChangeAndStoresNothing(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	doc := writeDoc(t, baseCfg(5099))
	out.Reset()
	run(t, s, "config import "+doc+" dry-run")
	if !strings.Contains(out.String(), "5099") || !strings.Contains(out.String(), "nothing was stored") {
		t.Errorf("%q", out)
	}
	noCandidate(t, s, out)
}

func TestImportStoresTheCandidateAndNothingRunsUntilACommit(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	n := e.rec.n()
	doc := writeDoc(t, baseCfg(5099))
	out.Reset()
	run(t, s, "config import "+doc)
	if !strings.Contains(out.String(), "candidate stored (revision") || !strings.Contains(out.String(), "nothing is running") || !strings.Contains(out.String(), "5099") {
		t.Errorf("%q", out)
	}
	if e.rec.n() != n {
		t.Fatal("an import applied a configuration")
	}
	out.Reset()
	run(t, s, "show config candidate trunks[0].port")
	if !strings.HasSuffix(strings.TrimSpace(out.String()), "5099") {
		t.Errorf("%q", out)
	}
	run(t, s, "configure", "commit", "exit")
	if e.rec.n() != n+1 || e.rec.applied[n].Trunks[0].Port != 5099 {
		t.Errorf("the commit that follows applies the import")
	}
}

func TestImportLeavesHostBoundSectionsAloneUnlessAsked(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	other := baseCfg(5099)
	other.Listen.Address = "192.0.2.77"
	doc := writeDoc(t, other)
	out.Reset()
	run(t, s, "config import "+doc+" dry-run")
	if strings.Contains(out.String(), "192.0.2.77") || !strings.Contains(out.String(), "left alone: listen, rtpengine") {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "config import "+doc+" dry-run host-bound")
	if !strings.Contains(out.String(), "192.0.2.77") || strings.Contains(out.String(), "left alone") {
		t.Errorf("%q", out)
	}
}

func TestImportRefusesWhatItShouldNotRead(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	dir := t.TempDir()
	good := writeDoc(t, baseCfg(5099))
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(dir, "huge.json")
	h, _ := os.Create(huge) //nolint:gosec // test path
	_ = h.Truncate(int64(configdoc.MaxBytes) + 1)
	_ = h.Close()
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"format":"osbc-config","version":9,"sections":["timers"],"config":{}}`), 0o600)
	junk := filepath.Join(dir, "junk.json")
	_ = os.WriteFile(junk, []byte("not json"), 0o600)
	for name, f := range map[string]string{"a link": link, "a directory": dir, "a missing file": filepath.Join(dir, "none"), "a huge file": huge, "a newer document": bad, "not json": junk} {
		if err := s.Exec(t.Context(), "config import "+f); err == nil {
			t.Errorf("%s was imported", name)
		}
	}
	fails(t, s, "config import "+bad, "newer")
	noCandidate(t, s, out) // nothing stored by the refusals
	fails(t, s, "config import", "usage")
	fails(t, s, "config import "+good+" sideways", "usage")
	fails(t, s, "config import "+good+" dry-run dry-run", "usage")
}

func TestAnInteractiveImportShowsTheChangeAndAsksFirst(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	doc := writeDoc(t, baseCfg(5099))
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	out.Reset()
	fails(t, s, "config import "+doc, "cancelled")
	if !strings.Contains(out.String(), "5099") || !strings.Contains(out.String(), "replaces") {
		t.Errorf("the question comes with the change: %q", out)
	}
	noCandidate(t, s, out)
	s.In = bufio.NewReader(strings.NewReader("yes\n"))
	run(t, s, "config import "+doc)
	run(t, s, "show config candidate")
}

func TestImportMustBeTypedInFullAndIsNotInTheConfigurationMode(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	doc := writeDoc(t, baseCfg(5099))
	for _, line := range []string{"c i " + doc, "conf imp " + doc, "config imp " + doc} {
		if err := s.Exec(t.Context(), line); err == nil {
			t.Errorf("%q ran", line) // `c` also abbreviates configure, so the message may be that command's: what matters is that nothing ran
		}
	}
	noCandidate(t, s, out)
	fails(t, s, "config imp "+doc, "")
	run(t, s, "configure")
	fails(t, s, "config import "+doc, "unknown command")
	fails(t, s, "config export x", "unknown command")
}

func TestAViewerMayExportButNotImport(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("vera", auth.RoleViewer)
	a, _, _ := e.loggedIn("alice")
	commitBase(t, a)
	v, _, _ := e.loggedIn("vera")
	run(t, v, "config export "+filepath.Join(t.TempDir(), "v.json"))
	fails(t, v, "config import "+writeDoc(t, baseCfg(5099)), "")
}

func TestHelpListsTheExchangeCommands(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "help config")
	if !strings.Contains(out.String(), "export") || !strings.Contains(out.String(), "import") {
		t.Errorf("%q", out)
	}
}

func TestImportSaysWhichSectionsItEmpties(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	empty := baseCfg(5060)
	empty.Routes = nil
	empty.Trunks = []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}
	doc := writeDoc(t, empty, "routes")
	out.Reset()
	run(t, s, "config import "+doc+" dry-run")
	if !strings.Contains(out.String(), "empties: routes") {
		t.Errorf("%q", out)
	}
}

// hookReader runs before on the first read: the moment the user answers a question.
type hookReader struct {
	r      io.Reader
	before func()
	done   bool
}

func (h *hookReader) Read(p []byte) (int, error) {
	if !h.done {
		h.done = true
		h.before()
	}
	return h.r.Read(p)
}

func TestAnInteractiveImportShowsTheFinalChangeWhenItDiffersFromThePreview(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s) // version 1: port 5060
	other, _, _ := e.loggedIn("alice")
	run(t, other, "configure", "set trunks[name=carrier-a].port 5100", "commit", "exit") // version 2
	doc := writeDoc(t, baseCfg(5099), "trunks")
	s.Interactive = true
	s.In = bufio.NewReader(&hookReader{r: strings.NewReader("yes\n"), before: func() {
		// while the question is open, what runs goes back to version 1 (a rollback does not touch the candidate's revision)
		run(t, other, "configure", "rollback 1", "exit")
	}})
	out.Reset()
	run(t, s, "config import "+doc)
	if !strings.Contains(out.String(), "the change differs from the one shown") || !strings.Contains(out.String(), "-      \"port\": 5060") {
		t.Errorf("%q", out)
	}
}

func TestAnInteractiveImportWithTheSameChangeSaysNothingMore(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	commitBase(t, s)
	doc := writeDoc(t, baseCfg(5099), "trunks")
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("yes\n"))
	out.Reset()
	run(t, s, "config import "+doc)
	if strings.Contains(out.String(), "differs") || !strings.Contains(out.String(), "candidate stored") {
		t.Errorf("%q", out)
	}
}

func TestExportOfAnExistingFileLeavesItAloneEvenWhenTheDataIsLarge(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	commitBase(t, s)
	f := filepath.Join(t.TempDir(), "keep.json")
	if err := os.WriteFile(f, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	fails(t, s, "config export "+f, "exists")
	if b, _ := os.ReadFile(f); string(b) != "precious" { //nolint:gosec // test path
		t.Error("an existing file was changed")
	}
}
