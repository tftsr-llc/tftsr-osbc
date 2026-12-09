// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// An image is built under the kernel of the build host, not the kernel of the image. A module looked up by name without
// -k is searched for in the host's module tree, and the build fails (or, worse, checks the wrong module).
func TestModulesAreLookedUpInTheImagesKernel(t *testing.T) {
	b, err := os.ReadFile("Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	commands := regexp.MustCompile(`modinfo [^;|)\n]*`).FindAllString(string(b), -1)
	if len(commands) == 0 {
		t.Fatal("the Containerfile checks no module")
	}
	for _, c := range commands {
		if !strings.Contains(c, "/usr/lib/modules/${kver}/") && !strings.Contains(c, `-k "${kver}"`) {
			t.Errorf("this asks about the running kernel, not the image's: %s", c)
		}
	}
}

// /lib is a link to /usr/lib, and modinfo -n answers with /lib: a path it returns is resolved before it is compared.
func TestAModulePathIsResolvedBeforeItIsCompared(t *testing.T) {
	b, err := os.ReadFile("Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "-n nft_rtpengine") && !strings.Contains(line, `readlink -f "$(modinfo `) {
			t.Errorf("the answer of modinfo -n is compared as it is: %s", strings.TrimSpace(line))
		}
	}
}
