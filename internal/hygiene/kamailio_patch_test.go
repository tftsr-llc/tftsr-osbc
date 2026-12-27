// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The tm module of Kamailio is patched and rebuilt. A patch must really go into the build, say where it comes from and be told to whoever gets the binary (the GPL
// asks for the source of what is shipped).
func TestAPatchOfKamailioIsBuiltInAndDeclared(t *testing.T) {
	const dir = "packaging/kamailio/"
	patches, err := filepath.Glob(filepath.Join(root, dir, "*.patch"))
	if err != nil || len(patches) == 0 {
		t.Fatalf("no patch of Kamailio found: %v", err)
	}
	cf := read(t, dir+"Containerfile")
	upstream := regexp.MustCompile(`(?m)^From ([0-9a-f]{40}) `)
	listed := regexp.MustCompile(`(?m)^  ([0-9a-f]{40}) `)
	at := 0
	for _, p := range patches {
		name := filepath.Base(p)
		if !strings.Contains(cf, "kamailio/"+name) {
			t.Errorf("%s: the Containerfile does not copy it", name)
		}
		// applied in the order of the names, which is the order they were made in
		i := strings.Index(cf, "-i /tmp/patches/"+name)
		if i < at {
			t.Errorf("%s: the Containerfile does not apply it, or not in the order of the names", name)
		}
		at = i
		for _, f := range []string{"THIRD_PARTY_LICENSES.md", "docs/KAMAILIO-BUILD.md"} {
			if !strings.Contains(read(t, f), name) {
				t.Errorf("%s: %s does not say the module carries it", name, f)
			}
		}
		text := read(t, dir+name)
		if strings.HasPrefix(text, "Local change to ") {
			continue
		}
		head, _, _ := strings.Cut(text, "\nFrom ")
		var in, from []string
		for _, m := range listed.FindAllStringSubmatch(head, -1) {
			in = append(in, m[1])
		}
		for _, m := range upstream.FindAllStringSubmatch(text, -1) {
			from = append(from, m[1])
		}
		if len(from) == 0 || strings.Join(in, " ") != strings.Join(from, " ") {
			t.Errorf("%s: the header lists the upstream commits %v and the patch is made of %v", name, in, from)
		}
	}
	if strings.Contains(read(t, "THIRD_PARTY_LICENSES.md"), "We do not modify Kamailio") {
		t.Error("THIRD_PARTY_LICENSES.md still says Kamailio is not modified")
	}
}

// The source of the module is a pinned image, like the media relay's, and it is the source of the Kamailio that is installed: a module of another version is
// refused at start, so a change of the version has to change both.
func TestTheKamailioSourceIsPinnedAndIsTheInstalledVersion(t *testing.T) {
	l := keyValues(t, "packaging/kamailio-src.lock")
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(l["commit"]) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(l["tree_sha256"]) || l["tag"] == "" {
		t.Fatalf("packaging/kamailio-src.lock is incomplete: %v", l)
	}
	for _, p := range []string{"kamailio", "kamailio-tls", "kamailio-http_client"} {
		if !strings.Contains(read(t, "packaging/rpms.list"), "\nkamailio "+p+"-"+l["tag"]+"-") {
			t.Errorf("packaging/rpms.list does not install %s %s, the version the module is built from", p, l["tag"])
		}
	}
	// version and release: a rebuild of the same version may be built with other options, which Kamailio refuses at start
	vr := regexp.MustCompile(`(?m)^kamailio kamailio-(` + regexp.QuoteMeta(l["tag"]) + `-\S+)$`).FindStringSubmatch(read(t, "packaging/rpms.list"))
	if vr == nil {
		t.Fatalf("packaging/rpms.list does not name the release of kamailio %s", l["tag"])
	}
	if !regexp.MustCompile(`(?m)^Requires: +.*\bkamailio = ` + regexp.QuoteMeta(vr[1]) + `(,|$)`).MatchString(read(t, "packaging/osbc/osbc.spec")) {
		t.Errorf("packaging/osbc/osbc.spec does not require kamailio = %s, the build its tm module is made for", vr[1])
	}
	p := readPin(t, "packaging/kamailio-src.digest", "src_lock")
	if want := hex12(read(t, "packaging/kamailio-src.lock")); p.lock != want {
		t.Errorf("packaging/kamailio-src.digest says the lock is %s but it is %s: build and push the source image and update the file", p.lock, want)
	}
	ref := p.image + "@" + checkPinValue(t, "packaging/kamailio-src.digest", p)
	cf := read(t, "packaging/kamailio/Containerfile")
	for _, must := range []string{
		"\nARG KAMAILIO_SRC_IMAGE=" + ref + "\n", "\nFROM ${KAMAILIO_SRC_IMAGE} AS src\n", "\nARG KAMAILIO_TAG=" + l["tag"] + "\n", "\nARG KAMAILIO_COMMIT=" + l["commit"] + "\n",
		"tree_sha256", "cat /src/COMMIT", "rpms/install.sh kamailio-tm-build", "/usr/lib64/osbc/kamailio/tm.so",
	} {
		if !strings.Contains(cf, must) {
			t.Errorf("packaging/kamailio/Containerfile lacks %q", must)
		}
	}
	if strings.Contains(cf, "git ") {
		t.Error("packaging/kamailio/Containerfile runs git: the source is the pinned image")
	}
	mk := read(t, "Makefile")
	for _, must := range []string{"\nKAMAILIO_SRC_IMAGE := " + ref + "\n", "--build-arg KAMAILIO_SRC_IMAGE=$(KAMAILIO_SRC_IMAGE_USED)", "kamailio-src-public-image"} {
		if !strings.Contains(mk, must) {
			t.Errorf("the Makefile lacks %q", must)
		}
	}
	if !strings.Contains(read(t, ".gitea/workflows/ci.yml"), "sh scripts/ci-fetch-inputs.sh kamailio-src") {
		t.Error(".gitea/workflows/ci.yml does not check the Kamailio source image")
	}
	if !strings.Contains(read(t, "packaging/osbc/files.list"), "\n0644 kamailio/tm.so /usr/lib64/osbc/kamailio/tm.so\n") {
		t.Error("the package osbc does not carry the patched tm module: an upgrade would not bring it")
	}
}

// The GPL (version 2, section 2a) wants a changed file to say that it was changed and when: every file a patch touches gets such a notice from a patch.
func TestEveryFileThatAPatchChangesSaysSoWithADate(t *testing.T) {
	patches, err := filepath.Glob(filepath.Join(root, "packaging/kamailio/*.patch"))
	if err != nil || len(patches) == 0 {
		t.Fatalf("no patch of Kamailio found: %v", err)
	}
	touched := map[string]bool{}
	noticed := map[string]bool{}
	notice := regexp.MustCompile(`^\+.*Changed by TFTSR .* on 20\d\d-\d\d-\d\d`)
	for _, p := range patches {
		file := ""
		for _, l := range strings.Split(read(t, "packaging/kamailio/"+filepath.Base(p)), "\n") {
			if f, ok := strings.CutPrefix(l, "+++ b/"); ok {
				file = f
				touched[f] = true
			}
			if notice.MatchString(l) {
				noticed[file] = true
			}
		}
	}
	for f := range touched {
		if !noticed[f] {
			t.Errorf("%s is changed by a patch and no patch puts a dated notice in it", f)
		}
	}
}

// A build step runs under set -e, which ignores the failure of a command negated with "!": a check written that way stops the build only if it happens to be
// the last command of its step, and silently stops doing so when a command is added after it.
func TestNoCheckOfAnImageBuildIsNegated(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, "packaging", "*", "Containerfile*"))
	named, err2 := filepath.Glob(filepath.Join(root, "packaging", "*", "*.Containerfile"))
	if err != nil || err2 != nil || len(files) < 2 || len(named) == 0 {
		t.Fatalf("Containerfiles not found: %v %v %v %v", files, named, err, err2)
	}
	files = append(files, named...)
	// "!" as a command of its own: at the start of a line or a RUN, or after ";" or "&&"; not the condition of an if or while
	negated := regexp.MustCompile(`(?:^\s*(?:RUN\s+(?:set -\w+;\s*)?)?|;\s*|&&\s*)! .*$`)
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		for _, line := range strings.Split(read(t, rel), "\n") {
			if l := strings.TrimSpace(line); strings.HasPrefix(l, "if ") || strings.HasPrefix(l, "elif ") || strings.HasPrefix(l, "while ") {
				continue
			}
			if negated.MatchString(line) {
				t.Errorf("%s: write this check as \"if ...; then exit 1; fi\": %s", rel, strings.TrimSpace(line))
			}
		}
	}
}
