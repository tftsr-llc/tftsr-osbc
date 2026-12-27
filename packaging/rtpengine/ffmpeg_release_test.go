// SPDX-License-Identifier: AGPL-3.0-only

package rtpengine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// An upgrade takes a package only when its version or release is higher. So a change of what osbc-ffmpeg is built from raises its Release, or a fix never reaches an
// installed node. Each line is a release and the digest of its inputs: a change of the inputs adds a line, it does not change one.
var ffmpegReleases = []struct{ nvr, inputs string }{
	{"7.1.6-1", "c1aca939f9eb8030b416281d90cbefeee0ac6f80984122a00976db5b90463d33"},
}

func TestAChangeOfTheFFmpegBuildRaisesItsRelease(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name) //nolint:gosec // fixed names of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	spec := read("osbc-ffmpeg.spec")
	body, changelog, found := strings.Cut(spec, "\n%changelog\n")
	version := regexp.MustCompile(`(?m)^Version:\s+(\S+)$`).FindStringSubmatch(body)
	release := regexp.MustCompile(`(?m)^Release:\s+(\d+)%\{\?dist\}$`).FindStringSubmatch(body)
	if !found || version == nil || release == nil {
		t.Fatal("osbc-ffmpeg.spec has no version, release or changelog")
	}
	nvr := version[1] + "-" + release[1]
	// the inputs: the spec (configure flags included) without its comments, release and changelog, and the locked source
	in := ""
	for _, l := range strings.Split(body+"\n"+read("../ffmpeg-src.lock"), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "Release:") {
			in += l + "\n"
		}
	}
	sum := sha256.Sum256([]byte(in))
	got := hex.EncodeToString(sum[:])
	last := ffmpegReleases[len(ffmpegReleases)-1]
	if last.nvr != nvr || last.inputs != got {
		t.Errorf("the build of osbc-ffmpeg is %s with inputs %s, recorded is %s with %s: raise Release in osbc-ffmpeg.spec, say why in its changelog and add the line here", nvr, got, last.nvr, last.inputs)
	}
	if !strings.Contains(strings.SplitN(changelog, "\n", 2)[0], " - "+nvr) {
		t.Errorf("the changelog does not begin with %s", nvr)
	}
	seen := map[string]bool{}
	for _, r := range ffmpegReleases {
		if seen[r.nvr] {
			t.Errorf("%s is recorded twice", r.nvr)
		}
		seen[r.nvr] = true
	}
}
