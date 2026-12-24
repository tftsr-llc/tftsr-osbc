// SPDX-License-Identifier: AGPL-3.0-only

package mib

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

func TestTheTextHasTheNumberInUse(t *testing.T) {
	for _, m := range Modules() {
		s, err := Text(m.Name, "")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(s, "@") || strings.Count(s, "{ enterprises "+pen.Number+" ") != 1 || !strings.HasPrefix(s, m.Name+" DEFINITIONS ::= BEGIN\n") {
			t.Errorf("%s: %.200q", m.Name, s)
		}
		s, err = Text(m.Name, "1.3.6.1.4.1.9999.5")
		if err != nil || !strings.Contains(s, "{ enterprises 9999 5 ") || strings.Contains(s, "enterprises "+pen.Number) {
			t.Errorf("%s with a root of the site: %v", m.Name, err)
		}
	}
}

func TestARootThatIsNoEnterpriseIsRefused(t *testing.T) {
	for _, oid := range []string{"1.3.6.1.2.1", "1.3.6.1.4.1", "1.3.6.1.4.1.", "1.3.6.1.4.1.x", "1.3.6.1.4.1.01", "1.3.6.1.4.1.1 }\nx", "1.3.6.1.4.1.4294967296"} {
		if s, err := Text(Alarm, oid); err == nil {
			t.Errorf("%q: %.80q", oid, s)
		}
	}
	if _, err := Text("../mib", ""); !errors.Is(err, ErrUnknown) {
		t.Errorf("%v", err)
	}
}

// The copies in docs are what `go run ./cmd/osbc-snmp mibs -dir docs` writes.
func TestTheCopiesInTheDocumentsAreTheModules(t *testing.T) {
	for _, m := range Modules() {
		want, err := Text(m.Name, "")
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join("../../docs", m.File()))
		if err != nil || string(got) != want {
			t.Errorf("docs/%s is not the module (%v): run `go run ./cmd/osbc-snmp mibs -dir docs`", m.File(), err)
		}
	}
}

// Every module says when it was changed, and its newest revision is that date.
func TestTheNewestRevisionIsTheDateOfTheModule(t *testing.T) {
	for _, m := range Modules() {
		s, _ := Text(m.Name, "")
		up := regexp.MustCompile(`LAST-UPDATED\s+"(\d{12}Z)"`).FindStringSubmatch(s)
		rev := regexp.MustCompile(`REVISION\s+"(\d{12}Z)"`).FindAllStringSubmatch(s, -1)
		if up == nil || len(rev) == 0 || rev[0][1] != up[1] {
			t.Fatalf("%s: %v %v", m.Name, up, rev)
		}
		for i := 1; i < len(rev); i++ {
			if rev[i][1] >= rev[i-1][1] {
				t.Errorf("%s: the revisions are not newest first: %v", m.Name, rev)
			}
		}
	}
}

// net-snmp, where the machine has it, reads the modules without a word (the strict check with smilint is an integration test).
func TestTheModulesAreReadByNetSNMP(t *testing.T) {
	prog, err := exec.LookPath("snmptranslate")
	if err != nil {
		t.Skip("no snmptranslate on this machine")
	}
	if _, err := os.Stat("/usr/share/snmp/mibs/SNMPv2-SMI.txt"); err != nil {
		t.Skip("no standard modules on this machine")
	}
	dir := t.TempDir()
	for _, m := range Modules() {
		s, _ := Text(m.Name, "")
		if err := os.WriteFile(filepath.Join(dir, m.File()), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range Modules() {
		cmd := exec.Command(prog, "-M", "+"+dir, "-m", m.Name, "-Pw", "-On", m.Name+"::"+first(t, m.Name)) //nolint:gosec,noctx // a test
		var said bytes.Buffer
		cmd.Stderr = &said // it also tells of the macros of the standard modules, which it skips
		out, err := cmd.Output()
		if err != nil || !regexp.MustCompile(`^\.`+regexp.QuoteMeta(pen.OID)+`[.0-9]*\n$`).Match(out) || regexp.MustCompile(`OSBC|Undefined|Cannot|Bad|Did not`).Match(said.Bytes()) {
			t.Errorf("%s: %v %s%s", m.Name, err, out, said.String())
		}
	}
}

func first(t *testing.T, name string) string {
	t.Helper()
	s, _ := Text(name, "")
	m := regexp.MustCompile(`(?m)^([a-z]\w*) OBJECT-TYPE`).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("%s has no object", name)
	}
	return m[1]
}
