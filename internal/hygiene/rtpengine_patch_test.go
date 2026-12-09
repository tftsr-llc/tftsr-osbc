// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The RTPEngine package is patched. A patch must really go into the build (the spec applies it, the build container gets it, a change to it rebuilds the
// RPM), say where it comes from (the upstream commit ids) and be told to whoever gets the binary: the GPL asks for the source of what is shipped, and a
// document that says "unmodified" would send them to the wrong one.
func TestAPatchOfTheMediaRelayIsBuiltInAndDeclared(t *testing.T) {
	const dir = "packaging/rtpengine/"
	patches, err := filepath.Glob(filepath.Join(root, dir, "*.patch"))
	if err != nil || len(patches) == 0 {
		t.Fatalf("no patch of the media relay found: %v", err)
	}
	spec := read(t, dir+"rtpengine.spec")
	if !strings.Contains(spec, "%autosetup -p1") {
		t.Error("the spec does not apply its patches (%autosetup -p1)")
	}
	upstream := regexp.MustCompile(`(?m)^From ([0-9a-f]{40}) `)
	listed := regexp.MustCompile(`(?m)^  ([0-9a-f]{40}) `)
	for _, p := range patches {
		name := filepath.Base(p)
		if !regexp.MustCompile(`(?m)^Patch\d+:\s+` + regexp.QuoteMeta(name) + `$`).MatchString(spec) {
			t.Errorf("%s: the spec does not name it", name)
		}
		for _, f := range []string{"Containerfile", "rpm-current.sh"} {
			if !strings.Contains(read(t, dir+f), name) {
				t.Errorf("%s: %s does not have it", name, f)
			}
		}
		for _, f := range []string{"THIRD_PARTY_LICENSES.md", "docs/RTPENGINE-BUILD.md"} {
			if !strings.Contains(read(t, f), name) {
				t.Errorf("%s: %s does not say the package carries it", name, f)
			}
		}
		text := read(t, dir+name)
		if strings.HasPrefix(text, "Local change to ") { // our own change, not a backport: there are no upstream commits to list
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
	if strings.Contains(read(t, "THIRD_PARTY_LICENSES.md"), "We do not modify Kamailio or RTPEngine") {
		t.Error("THIRD_PARTY_LICENSES.md still says RTPEngine is not modified")
	}
}
