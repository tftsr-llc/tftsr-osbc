// SPDX-License-Identifier: AGPL-3.0-only

// Package hygiene checks the repository's licensing paperwork: the license text, the notices, the contributor
// agreement, the third-party list and the SPDX headers. It holds no production code.
package hygiene

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const root = "../.."

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // fixed repository paths
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return string(b)
}

func TestTheLicenseFilesExist(t *testing.T) {
	// The canonical text published at https://www.gnu.org/licenses/agpl-3.0.txt (checked byte for byte).
	sum := sha256.Sum256([]byte(read(t, "LICENSE")))
	if got := hex.EncodeToString(sum[:]); got != "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0" {
		t.Errorf("LICENSE is not the canonical text of the GNU AGPL version 3 (sha256 %s)", got)
	}
	for _, f := range []string{"NOTICE", "CLA.md", "CLA-CORPORATE.md", "CONTRIBUTING.md", "CONTRIBUTORS.md", "TRADEMARKS.md", "THIRD_PARTY_LICENSES.md"} {
		if strings.TrimSpace(read(t, f)) == "" {
			t.Errorf("%s is empty", f)
		}
	}
	if n := read(t, "NOTICE"); !strings.Contains(n, "AGPL-3.0-only") {
		t.Error("NOTICE does not state the license")
	}
	for _, f := range []string{"CLA.md", "CLA-CORPORATE.md"} {
		c := strings.Join(strings.Fields(read(t, f)), " ")
		i := strings.Index(c, "under any license terms")
		if i < 0 {
			t.Errorf("%s must let the Project Owner relicense: that is what makes the commercial license possible", f)
			continue
		}
		// The relicensing grant is to the Project Owner alone: if it also went to every recipient, anyone could use a
		// contribution in a closed product.
		from := i - 400
		if from < 0 {
			from = 0
		}
		if strings.Contains(c[from:i], "every recipient") {
			t.Errorf("%s grants the any-terms license to every recipient, not only the Project Owner", f)
		}
		if !strings.Contains(c, "gives recipients of the Licensed Software no direct license beyond") {
			t.Errorf("%s does not say recipients receive contributions only through the Project Owner's license", f)
		}
		if !strings.Contains(c, "The Foundation for Technology Software and Reliability (DBA: TFTSR)") {
			t.Errorf("%s does not name the project owner", f)
		}
		if !strings.Contains(c, "patent") || !strings.Contains(c, "counterclaim") {
			t.Errorf("%s has no complete patent license", f)
		}
	}
	if n := strings.Join(strings.Fields(read(t, "NOTICE")), " "); !strings.Contains(n, "The Foundation for Technology Software and Reliability (DBA: TFTSR)") {
		t.Error("NOTICE does not name the copyright holder")
	}
}

// Every Go file states its license. Files copied from or derived from third-party code must say so with their own
// identifier and are listed in THIRD_PARTY_LICENSES.md instead.
func TestEveryGoFileHasItsSPDXHeader(t *testing.T) {
	skip := func(name string) bool {
		return strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" ||
			strings.HasPrefix(name, "kamailio-run-") || strings.HasPrefix(name, "kamailio-check-") ||
			strings.HasPrefix(name, "osbc-root-") || strings.HasPrefix(name, "osbc-deploy-") || strings.HasPrefix(name, "osbc-systemd-")
	}
	count := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skip(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		count++
		f, err := os.Open(p) //nolint:gosec // walking our own repository
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		sc.Scan()
		if first := sc.Text(); first != "// SPDX-License-Identifier: AGPL-3.0-only" {
			t.Errorf("%s: first line is %q, want the AGPL-3.0-only SPDX header", p, first)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count < 10 {
		t.Fatalf("only %d Go files found: the walk is wrong", count)
	}
}

// The RTPEngine spec file is derived from upstream's (GPL-3.0) and stays GPL-3.0-only.
func TestTheDerivedSpecFileKeepsItsOwnLicense(t *testing.T) {
	spec := read(t, "packaging/rtpengine/rtpengine.spec")
	head := spec
	if len(head) > 400 {
		head = head[:400]
	}
	if !strings.Contains(head, "SPDX-License-Identifier: GPL-3.0-only") {
		t.Error("packaging/rtpengine/rtpengine.spec must carry SPDX-License-Identifier: GPL-3.0-only")
	}
	if !strings.Contains(read(t, "THIRD_PARTY_LICENSES.md"), "rtpengine.spec") {
		t.Error("THIRD_PARTY_LICENSES.md must list the derived spec file")
	}
}

func TestTheCodeOwnerIsSet(t *testing.T) {
	co := read(t, ".gitea/CODEOWNERS")
	var rules int
	for _, l := range strings.Split(co, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		// Gitea parses the pattern as a regular expression (so "*" does not even compile there): ".*" is every file.
		re, err := regexp.Compile("^" + f[0] + "$")
		if len(f) < 2 || err != nil || !re.MatchString("internal/render/kamailio.go") || !strings.HasPrefix(f[1], "@") {
			t.Errorf("CODEOWNERS line %q: want a regular expression that matches every file, then '@owner' (use '.* @owner')", l)
		}
		rules++
	}
	if rules == 0 {
		t.Error("CODEOWNERS has no rule")
	}
}

// Every third-party Go module we depend on appears in THIRD_PARTY_LICENSES.md. Today there are none.
func TestEveryGoModuleIsListed(t *testing.T) {
	mod := read(t, "go.mod")
	list := read(t, "THIRD_PARTY_LICENSES.md")
	inBlock := false
	for _, l := range strings.Split(mod, "\n") {
		l = strings.TrimSpace(l)
		var path string
		switch {
		case l == "require (":
			inBlock = true
			continue
		case l == ")":
			inBlock = false
			continue
		case strings.HasPrefix(l, "require "):
			path = strings.Fields(strings.TrimPrefix(l, "require "))[0]
		case inBlock && l != "" && !strings.HasPrefix(l, "//"):
			path = strings.Fields(l)[0]
		}
		if path != "" && !strings.Contains(list, path) {
			t.Errorf("go.mod requires %s but THIRD_PARTY_LICENSES.md does not list it", path)
		}
	}
}

func TestTheImageBillOfMaterialsListsWhatWeShip(t *testing.T) {
	bom := read(t, "docs/bom/osbc-sbc-image-rpms.tsv")
	for _, pkg := range []string{"\nkamailio\t", "\nngcp-rtpengine\t", "\nrocky-release\t"} {
		if !strings.Contains(bom, pkg) {
			t.Errorf("the image bill of materials lacks %q", strings.TrimSpace(pkg))
		}
	}
}

// Placeholders and drafts that must be gone before anything is published or any outside contribution is accepted.
// Run with `make release-check` (OSBC_RELEASE=1) before publishing; skipped otherwise because today they are all still there.
func TestReleaseBlockers(t *testing.T) {
	if os.Getenv("OSBC_RELEASE") != "1" {
		t.Skip("release check: set OSBC_RELEASE=1")
	}
	for _, f := range []string{"CLA.md", "CLA-CORPORATE.md", "TRADEMARKS.md", "NOTICE", "CONTRIBUTORS.md", "THIRD_PARTY_LICENSES.md"} {
		c := read(t, f)
		for _, bad := range []string{"to be filled in", "to be confirmed", "to be added", "DRAFT", "Outside contributions are not being accepted"} {
			if strings.Contains(c, bad) {
				t.Errorf("%s still contains %q", f, bad)
			}
		}
	}
	if strings.Contains(read(t, "CONTRIBUTING.md"), "Outside contributions are not being accepted") {
		t.Error("CONTRIBUTING.md still says outside contributions are not accepted")
	}
	internal := "gogs." + "tftsr.com" // built from parts so this file does not match its own scan
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (strings.HasPrefix(d.Name(), ".") && d.Name() != ".github" && d.Name() != ".gitea" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		b, rerr := os.ReadFile(p) //nolint:gosec // walking our own repository
		if rerr == nil && strings.Contains(string(b), internal) {
			t.Errorf("%s still names the internal Gitea host", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".github", "CODEOWNERS")); err != nil {
		t.Error(".github/CODEOWNERS (the owner's GitHub handle) must exist before the mirror is created")
	}
}
