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

// A bare image ID as the base of a build is looked up as a registry name by newer Docker (the containerd image store): "failed to
// resolve source metadata for docker.io/library/sha256:...". build.sh gives the product image a local tag named after its ID and builds
// on that tag, which names the same image and resolves locally.
func TestTheBuildScriptBuildsOnATagNotABareImageID(t *testing.T) {
	b, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, `PRODUCT_IMAGE=$image_id`) {
		t.Error("build.sh passes the bare image ID as the base image")
	}
	if !regexp.MustCompile(`"\$engine" tag "\$image_id" "\$product_tag"`).MatchString(s) {
		t.Error("build.sh does not tag the product image before building on it")
	}
	if !strings.Contains(s, `PRODUCT_IMAGE=$product_tag`) {
		t.Error("build.sh does not build on the tag")
	}
}
