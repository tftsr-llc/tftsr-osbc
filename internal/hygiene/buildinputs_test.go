// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Build inputs (docs/BUILD-INPUTS.md): what goes into a build is controlled by the owner's Harbor. The Gitea workflows and the
// Containerfiles are STRICT: images come from harbor.tftsr.com by digest, the Go modules from the vendor tree of a Harbor image
// pinned by digest, tools from a Harbor image pinned by digest, and the Go proxy is off.

const harborHost = "harbor.tftsr.com/osbc-build/"

var (
	shaRef      = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	digestValue = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

	unsafeFetches = []struct {
		re  *regexp.Regexp
		why string
	}{
		{regexp.MustCompile(`\bgo\s+install\b[^\n]*@`), "go install of a package at a version (fetched from the Go proxy at build time)"},
		{regexp.MustCompile(`\bgo\s+run\s+[^\s]*@`), "go run of a package at a version"},
		{regexp.MustCompile(`(^|[\s;&|(])go\s+get\b`), "go get"},
		{regexp.MustCompile(`\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`), "a download piped into a shell"},
		{regexp.MustCompile(`\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(python3?|perl)\b`), "a download piped into an interpreter"},
		{regexp.MustCompile(`\b(curl|wget)\b[^\n]*(&&|;)\s*(sudo\s+)?(ba|z|da)?sh\b`), "a download run by a shell"},
		{regexp.MustCompile(`(?i)^\s*ADD\s+(--\S+\s+)*https?://`), "ADD of a URL"},
		{regexp.MustCompile(`\bpip3?\s+install\b`), "pip install"},
		{regexp.MustCompile(`\bnpm\s+(install|i|ci)\b`), "npm install"},
		{regexp.MustCompile(`\bgit\s+(clone|submodule|ls-remote)\b`), "a git clone of an input (the source is a pinned Harbor image)"},
		{regexp.MustCompile(`\bgit\s+archive\s+[^\n]*--remote\b`), "a git archive of a remote repository"},
	}
	goModDownload = regexp.MustCompile(`\bgo\s+mod\s+download\b`)
	goproxyValue  = regexp.MustCompile(`GOPROXY(?:[=:]\s*|\s+)["']?([^\s"';]+)`)

	// the one line that may use the Go proxy: the public build's way to make the module tree (every module is checked against go.sum)
	sanctionedPublic = "RUN GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOSUMDB=off GOPROXY=https://proxy.golang.org go mod vendor # public-build-only"
)

// checkBuildFile returns what a Dockerfile, Containerfile, workflow or Makefile does that lets an input in from outside the owner's
// control. strict files may not name a Go proxy at all unless it is off; a line that ends in "# public-build-only" is the one
// sanctioned way to use the proxy (the public GitHub build, which cannot reach Harbor).
func checkBuildFile(text string, strict bool) []string {
	var bad []string
	for _, l := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(l)
		if strings.HasPrefix(trim, "#") || trim == "" {
			continue
		}
		for _, u := range unsafeFetches {
			if u.re.MatchString(l) {
				bad = append(bad, u.why+": "+trim)
			}
		}
		if trim == sanctionedPublic {
			continue
		}
		if m := goproxyValue.FindStringSubmatch(l); m != nil && strict && m[1] != "off" {
			bad = append(bad, "GOPROXY other than off in a strict build: "+trim)
		}
		if strict && strings.Contains(l, "-mod=mod") {
			bad = append(bad, "-mod=mod lets the build add modules: "+trim)
		}
		if strict && goModDownload.MatchString(l) {
			bad = append(bad, "go mod download fetches modules: "+trim)
		}
	}
	return bad
}

// checkImages returns the image references of a Containerfile or workflow that are not pinned by digest or not in Harbor. A local
// image built here (osbc-...) and a reference through a build argument (its default is checked as an ARG) are fine.
func checkImages(text string) []string {
	var bad []string
	stages := map[string]bool{"scratch": true}
	check := func(ref, line string) {
		ref = strings.Trim(ref, `"'`)
		switch {
		case ref == "" || strings.Contains(ref, "${") || stages[ref] || strings.HasPrefix(ref, "osbc-"):
			return
		case !shaRef.MatchString(ref):
			bad = append(bad, "image not pinned by digest: "+line)
		case !strings.HasPrefix(ref, harborHost):
			bad = append(bad, "image not from Harbor: "+line)
		}
	}
	for _, l := range strings.Split(text, "\n") {
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		f := strings.Fields(l)
		switch {
		case len(f) >= 2 && strings.EqualFold(f[0], "FROM"):
			ref := f[1]
			for _, x := range f[1:] {
				if !strings.HasPrefix(x, "--") {
					ref = x
					break
				}
			}
			check(ref, strings.TrimSpace(l))
			if len(f) >= 4 && strings.EqualFold(f[len(f)-2], "AS") {
				stages[f[len(f)-1]] = true
			}
		case len(f) >= 2 && f[0] == "ARG" && strings.Contains(f[1], "_IMAGE=") && !strings.HasPrefix(f[1], "MODULES_IMAGE="):
			check(strings.SplitN(f[1], "=", 2)[1], strings.TrimSpace(l))
		case len(f) >= 2 && f[0] == "ARG" && strings.HasPrefix(f[1], "MODULES_IMAGE="):
			check(strings.SplitN(f[1], "=", 2)[1], strings.TrimSpace(l))
		case len(f) == 2 && f[0] == "image:":
			check(f[1], strings.TrimSpace(l))
		}
	}
	return bad
}

func keyValues(t *testing.T, rel string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, l := range strings.Split(read(t, rel), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			t.Fatalf("%s: not key=value: %q", rel, l)
		}
		m[k] = v
	}
	return m
}

func hex12(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func TestTheBuildFileGuardRejectsWhatItMust(t *testing.T) {
	for name, text := range map[string]string{
		"go install at a version": "RUN go install github.com/x/y/cmd/y@v1.2.3\n",
		"go install, latest":      "      - run: go install golang.org/x/vuln/cmd/govulncheck@latest\n",
		"go run at a version":     "  go run github.com/x/y@v1\n",
		"go get":                  "RUN cd /src && go get example.com/m\n",
		"curl into sh":            "RUN curl -fsSL https://example.com/i.sh | sh\n",
		"wget into bash":          "      - run: wget -qO- https://example.com/i | sudo bash\n",
		"curl into python":        "RUN curl -s https://example.com/x.py | python3\n",
		"pip install":             "RUN pip install requests\n",
		"npm install":             "RUN npm ci\n",
		"the public proxy":        "ENV GOPROXY=https://proxy.golang.org\n",
		"a direct proxy":          "      GOPROXY: direct\n",
		"mod=mod":                 "ENV GOFLAGS=-mod=mod\n",
		"a bare -mod=mod":         "RUN go build -mod=mod ./...\n",
		"proxy, space form":       "ENV GOPROXY https://proxy.golang.org\n",
		"curl -o then sh":         "RUN curl -fsSLo /tmp/i.sh https://example.com/i.sh && sh /tmp/i.sh\n",
		"ADD of a URL":            "ADD https://example.com/x.tgz /opt/\n",
		"go mod download":         "RUN go mod download\n",
		"a copied exemption":      "RUN GOPROXY=https://evil.example go mod vendor # public-build-only\n",
	} {
		if len(checkBuildFile(text, true)) == 0 {
			t.Errorf("the guard accepts %s", name)
		}
	}
	for name, text := range map[string]string{
		"a comment":           "# never go install foo@v1 here\n",
		"the proxy off":       "ENV GOPROXY=off\n",
		"a quoted proxy off":  "      GOPROXY: \"off\"\n",
		"the sanctioned line": sanctionedPublic + "\n",
		"go mod vendor":       "RUN go mod vendor\n",
	} {
		if bad := checkBuildFile(text, true); len(bad) != 0 {
			t.Errorf("the guard rejects %s: %v", name, bad)
		}
	}
	// outside strict files only the fetches are refused, not a proxy
	if bad := checkBuildFile("      GOPROXY: https://proxy.golang.org\n", false); len(bad) != 0 {
		t.Errorf("a non-strict file may use the proxy: %v", bad)
	}
}

func TestTheImageGuardRejectsWhatItMust(t *testing.T) {
	good := harborHost + "golang:1.27.5@sha256:" + strings.Repeat("a", 64)
	for name, text := range map[string]string{
		"an unpinned FROM":       "FROM golang:1.27\n",
		"a tag-only Harbor FROM": "FROM " + harborHost + "golang:1.27.5\n",
		"a pinned upstream FROM": "FROM golang:1.27@sha256:" + strings.Repeat("b", 64) + "\n",
		"an unpinned ARG":        "ARG GO_IMAGE=golang:1.27\n",
		"an unpinned image key":  "    container:\n      image: golang:1.27-bookworm\n",
		"a commented bad image":  "      image: golang:1.27-bookworm # pinned later\n",
		"a pinned non-Harbor":    "      image: golang:1.27-bookworm@sha256:" + strings.Repeat("c", 64) + "\n",
	} {
		if len(checkImages(text)) == 0 {
			t.Errorf("the guard accepts %s", name)
		}
	}
	for name, text := range map[string]string{
		"Harbor, pinned":         "ARG GO_IMAGE=" + good + "\nFROM ${GO_IMAGE} AS tools\n",
		"a commented good image": "      image: " + good + " # the Go image\n",
		"scratch":                "FROM scratch AS x\n",
		"a stage":                "FROM " + good + " AS a\nFROM a AS b\n",
		"a local image":          "ARG KAMAILIO_IMAGE=osbc-kamailio:dev\nFROM ${KAMAILIO_IMAGE}\n",
		"no default":             "ARG PRODUCT_IMAGE\nFROM ${PRODUCT_IMAGE}\n",
	} {
		if bad := checkImages(text); len(bad) != 0 {
			t.Errorf("the guard rejects %s: %v", name, bad)
		}
	}
}

func containerfiles(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(root, "packaging", "*", "Containerfile"))
	if err != nil || len(m) == 0 {
		t.Fatalf("no Containerfiles: %v", err)
	}
	return m
}

func giteaWorkflows(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(root, ".gitea", "workflows", "*.yml"))
	if err != nil || len(m) == 0 {
		t.Fatalf("no Gitea workflows: %v", err)
	}
	return m
}

func TestNoBuildFileFetchesAnInputFromOutsideTheOwnersControl(t *testing.T) {
	strictFiles := append(containerfiles(t), giteaWorkflows(t)...)
	for _, f := range strictFiles {
		b, err := os.ReadFile(f) //nolint:gosec // repository files
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range checkBuildFile(string(b), true) {
			t.Errorf("%s: %s", filepath.Base(filepath.Dir(f))+"/"+filepath.Base(f), msg)
		}
		for _, msg := range checkImages(string(b)) {
			t.Errorf("%s: %s", filepath.Base(f), msg)
		}
	}
	for _, rel := range []string{".github/workflows/ci.yml", ".github/workflows/cla.yml", "Makefile", "scripts/ci-annotate-failures.sh", "scripts/ci-fetch-inputs.sh", "scripts/mirror-to-github.sh"} {
		for _, msg := range checkBuildFile(read(t, rel), false) {
			t.Errorf("%s: %s", rel, msg)
		}
	}
}

func TestTheModuleImageIsPinnedAndMatchesGoSum(t *testing.T) {
	kv := keyValues(t, "packaging/modules.digest")
	if want := hex12(read(t, "go.sum")); kv["go_sum"] != want {
		t.Errorf("packaging/modules.digest says go.sum is %s but it is %s: build and push the module image of the new go.sum (docs/BUILD-INPUTS.md) and update the file", kv["go_sum"], want)
	}
	if !digestValue.MatchString(kv["digest"]) {
		t.Errorf("packaging/modules.digest: digest %q is not a sha256 digest (PENDING is a draft state: the module image of this go.sum must be pushed to Harbor and its digest written here before the change can be merged)", kv["digest"])
		return
	}
	if !strings.HasPrefix(kv["image"], harborHost) || strings.ContainsAny(kv["image"], "@:") && !strings.Contains(kv["image"], harborHost) {
		t.Errorf("packaging/modules.digest: image %q is not in the Harbor project osbc-build", kv["image"])
	}
	cf := read(t, "packaging/sbc/Containerfile")
	if !strings.Contains(cf, "\nARG MODULES_IMAGE="+kv["image"]+"@"+kv["digest"]+"\n") {
		t.Error("packaging/sbc/Containerfile does not default MODULES_IMAGE to the image and digest in packaging/modules.digest")
	}
}

func TestTheToolsImageIsPinnedAndMatchesTheToolsModule(t *testing.T) {
	kv := keyValues(t, "packaging/tools.digest")
	if want := hex12(read(t, "tools/go.mod"), read(t, "tools/go.sum")); kv["tools_sum"] != want {
		t.Errorf("packaging/tools.digest says tools/go.mod+go.sum are %s but they are %s: rebuild the tools image (docs/BUILD-INPUTS.md) and update the file", kv["tools_sum"], want)
	}
	if !digestValue.MatchString(kv["digest"]) {
		t.Errorf("packaging/tools.digest: digest %q is not a sha256 digest (PENDING is a draft state: the tools image must be pushed to Harbor and its digest written here before the change can be merged)", kv["digest"])
	}
	if !strings.HasPrefix(kv["image"], harborHost) {
		t.Errorf("packaging/tools.digest: image %q is not in the Harbor project osbc-build", kv["image"])
	}
}

func TestTheVendorTreeIsNeverCommitted(t *testing.T) {
	if !regexp.MustCompile(`(?m)^/vendor/$`).MatchString(read(t, ".gitignore")) {
		t.Error(".gitignore does not ignore /vendor/ (it comes from the Harbor module image)")
	}
	if _, err := os.Stat(filepath.Join(root, "vendor")); err == nil {
		if out, _ := exec.CommandContext(context.Background(), "git", "-C", root, "ls-files", "vendor").Output(); len(out) > 0 { //nolint:gosec // fixed arguments
			t.Error("vendor/ is committed")
		}
	}
}

func TestTheContainerfileBuildsOnlyFromTheVendorTreeOfTheHarborImage(t *testing.T) {
	cf := read(t, "packaging/sbc/Containerfile")
	for _, must := range []string{
		"\nARG MODULES_SOURCE=harbor\n",
		"AS modules-harbor",
		"FROM modules-${MODULES_SOURCE} AS modules",
		"COPY --from=modules /vendor ./vendor",
		"cmp /modules/go.sum go.sum",
		"ENV GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off",
	} {
		if !strings.Contains(cf, must) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", must)
		}
	}
	// the public build's way in is marked, and is the only use of the proxy
	if n := strings.Count(cf, "# public-build-only"); n != 1 || !strings.Contains(cf, "\n"+sanctionedPublic+"\n") {
		t.Errorf("packaging/sbc/Containerfile has %d public-build-only lines, want exactly 1", n)
	}
}

// The Makefile hands the same references to docker build that the Containerfiles default to, so that `make` and a bare
// `docker build` use the same inputs; BUILD_INPUTS=public only strips the Harbor prefix (the GitHub runners cannot reach Harbor).
func TestTheMakefileAndTheContainerfilesAgreeOnTheBaseImages(t *testing.T) {
	mk := read(t, "Makefile")
	ref := regexp.MustCompile(`harbor\.tftsr\.com/osbc-build/[a-z]+:[0-9.]+@sha256:[0-9a-f]{64}`)
	for _, c := range []struct{ makeVar, file, arg string }{
		{"GO_IMAGE", "packaging/sbc/Containerfile", "GO_IMAGE"},
		{"ROCKY_IMAGE", "packaging/kamailio/Containerfile", "ROCKY_IMAGE"},
		{"ROCKY_IMAGE", "packaging/rtpengine/Containerfile", "ROCKY_IMAGE"},
	} {
		m := regexp.MustCompile(`(?m)^` + c.makeVar + ` := (\S+)$`).FindStringSubmatch(mk)
		a := regexp.MustCompile(`(?m)^ARG ` + c.arg + `=(\S+)$`).FindStringSubmatch(read(t, c.file))
		if m == nil || a == nil || !ref.MatchString(m[1]) || m[1] != a[1] {
			t.Errorf("%s in the Makefile and ARG %s in %s are not the same pinned Harbor reference (%v / %v)", c.makeVar, c.arg, c.file, m, a)
		}
	}
	if !strings.Contains(mk, "BUILD_INPUTS") || !strings.Contains(mk, "MODULES_SOURCE=proxy") {
		t.Error("the Makefile has no BUILD_INPUTS=public mode for the GitHub runners")
	}
}

func TestTheGiteaWorkflowsAreStrictAndGateOnVulnerabilities(t *testing.T) {
	ci := read(t, ".gitea/workflows/ci.yml")
	for _, must := range []string{
		"image: " + harborHost + "golang:",
		"username: ${{ secrets.HARBOR_PULL_USER }}",
		"password: ${{ secrets.HARBOR_PULL_PASSWORD }}",
		"GOFLAGS: -mod=vendor",
		"GOPROXY: \"off\"",
		"GOSUMDB: \"off\"",
		"GOTOOLCHAIN: local",
		"sh scripts/ci-fetch-inputs.sh modules",
		"sh scripts/ci-fetch-inputs.sh tools",
		"govulncheck -mode=source ./...",
	} {
		if !strings.Contains(ci, must) {
			t.Errorf(".gitea/workflows/ci.yml lacks %q", must)
		}
	}
	for _, bad := range []string{"continue-on-error", "|| true", "go install"} {
		if strings.Contains(ci, bad) {
			t.Errorf(".gitea/workflows/ci.yml contains %q", bad)
		}
	}
	if !strings.Contains(ci, "\n  vulncheck:\n") || !strings.Contains(ci, "pull_request: {}") {
		t.Error(".gitea/workflows/ci.yml has no vulncheck job on pull requests")
	}
	for _, f := range giteaWorkflows(t) {
		b := read(t, filepath.Join(".gitea", "workflows", filepath.Base(f)))
		if strings.Contains(b, "image:") && !strings.Contains(b, "secrets.HARBOR_PULL_PASSWORD") {
			t.Errorf("%s names a job image but no Harbor pull credentials", filepath.Base(f))
		}
	}
}

func TestTheGitHubWorkflowGatesOnVulnerabilitiesWithoutHarbor(t *testing.T) {
	ci := read(t, ".github/workflows/ci.yml")
	for _, must := range []string{"govulncheck -mode=source ./...", "-modfile=tools/go.mod", "GOFLAGS: -mod=readonly"} {
		if !strings.Contains(ci, must) {
			t.Errorf(".github/workflows/ci.yml lacks %q", must)
		}
	}
	for _, bad := range []string{"harbor.tftsr.com", "HARBOR", "go install", "continue-on-error", "|| true"} {
		if strings.Contains(ci, bad) {
			t.Errorf(".github/workflows/ci.yml contains %q", bad)
		}
	}
	if !strings.Contains(ci, "BUILD_INPUTS=public") {
		t.Error(".github/workflows/ci.yml builds the image without BUILD_INPUTS=public")
	}
}

// A digest that is not there yet must stop CI with a message that says what to do, not with a registry error.
func TestCIStopsClearlyWhenAToolsDigestIsMissing(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"tools.digest":   "tools_sum=" + hex12(read(t, "tools/go.mod"), read(t, "tools/go.sum")) + "\nimage=harbor.tftsr.com/osbc-build/osbc-gotools\ndigest=PENDING\n",
		"modules.digest": read(t, "packaging/modules.digest"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(context.Background(), "sh", filepath.Join(root, "scripts", "ci-fetch-inputs.sh"), "tools") //nolint:gosec // our own script
	cmd.Env = append(os.Environ(), "OSBC_PACKAGING="+dir, "HARBOR_PULL_USER=u", "HARBOR_PULL_PASSWORD=p")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("the script went on without a digest: %s", out)
	}
	for _, want := range []string{"PENDING", "docs/BUILD-INPUTS.md"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the message does not say %q: %s", want, out)
		}
	}
}

func TestCIStopsWhenTheModuleImageIsNotTheOneOfThisGoSum(t *testing.T) {
	dir := t.TempDir()
	body := "go_sum=000000000000\nimage=harbor.tftsr.com/osbc-build/osbc-gomod\ndigest=sha256:" + strings.Repeat("a", 64) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "modules.digest"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "sh", filepath.Join(root, "scripts", "ci-fetch-inputs.sh"), "modules") //nolint:gosec // our own script
	cmd.Env = append(os.Environ(), "OSBC_PACKAGING="+dir, "HARBOR_PULL_USER=u", "HARBOR_PULL_PASSWORD=p")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "go.sum") {
		t.Fatalf("a module image of another go.sum was accepted: %v %s", err, out)
	}
}
