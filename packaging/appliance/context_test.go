// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The disk is built from the Containerfile by build.sh: every file it copies must be in the context build.sh gives it, or the disk cannot be built at all.
func TestTheBuildScriptsContextHoldsEveryFileTheContainerfileCopies(t *testing.T) {
	script, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`"\$engine" build [^\n]*-f "\$here/Containerfile" "\$here([^"]*)"`).FindSubmatch(script)
	if m == nil {
		t.Fatal("build.sh's build of the Containerfile was not found")
	}
	context := filepath.Join(".", string(m[1]))
	file, err := os.ReadFile("Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	copied := 0
	for _, line := range strings.Split(string(file), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "COPY" || strings.HasPrefix(f[1], "--from=") {
			continue
		}
		for _, src := range f[1 : len(f)-1] {
			copied++
			if _, err := fs.Stat(os.DirFS(context), strings.TrimSuffix(src, "/")); err != nil {
				t.Errorf("%s is not in the context %q", src, context)
			}
		}
	}
	if copied == 0 {
		t.Fatal("the Containerfile copies nothing")
	}
}
