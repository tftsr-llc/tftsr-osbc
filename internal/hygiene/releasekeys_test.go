// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	vendorPub  = "internal/license/vendor.pub"
	supportPub = "internal/support/support.pub"
	testPub    = "internal/support/testdata/support-test.pub"
	realVendor = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
	realKey    = "Key-Id: osbc-support-v1\n-----BEGIN PUBLIC KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END PUBLIC KEY-----\n"
)

// A tree with what the builds read before they build. What stands for docker in it writes down that it was asked, and answers with the labels of an image.
func keyTree(t *testing.T, vendor, support string) (dir string, run func(env []string, name string, args ...string) (string, error)) {
	t.Helper()
	dir = t.TempDir()
	put := func(name, s string, mode os.FileMode) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"Makefile", "packaging/release-keys.sh", "packaging/iso/build.sh", testPub} {
		put(n, read(t, n), 0o600)
	}
	put(vendorPub, vendor, 0o600)
	put(supportPub, support, 0o600)
	put("release.pub", "x", 0o600)
	put("bin/go", "#!/bin/sh\nexit 0\n", 0o700) // the tools of the build: what they refuse is tested where they are
	put("bin/docker", "#!/bin/sh\necho \"$*\" >> \"$DOCKER_LOG\"\ncase \"$*\" in *Labels*) echo \"$LABELS\"; exit 0;; esac\ncase \"$1\" in image) echo sha256:0123456789abcdef0123;; *) exit 9;; esac\n", 0o700)
	return dir, func(env []string, name string, args ...string) (string, error) {
		c := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // programs of the test
		c.Dir = dir
		c.Env = append([]string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "DOCKER_LOG=" + filepath.Join(dir, "docker.log")}, env...)
		out, err := c.CombinedOutput()
		return string(out), err
	}
}

func TestTheKeysOfDevelopmentAreRefusedInARelease(t *testing.T) {
	dev, test := read(t, vendorPub), read(t, testPub)
	if m := regexp.MustCompile(`developmentFingerprint = "([0-9a-f]{64})"`).FindStringSubmatch(read(t, "internal/license/release_test.go")); m == nil || !strings.Contains(read(t, "packaging/release-keys.sh"), m[1]) {
		t.Error("release-keys.sh does not know the development key of internal/license/release_test.go")
	} else if strings.Contains(read(t, "packaging/release-keys.sh"), strings.TrimSpace(dev)) {
		t.Error("the key itself is in the script: a secret scanner takes it for a secret")
	}
	for name, c := range map[string]struct {
		vendor, support string
		env             []string
		says            string // "": it is fine, and nothing is said
	}{
		"both real":                           {realVendor, realKey, nil, ""},
		"the development license":             {dev, realKey, nil, "vendor.pub"},
		"the test key of support":             {realVendor, test, nil, "support.pub"},
		"it under another name":               {realVendor, strings.Replace(test, "Key-Id: test-v1", "Key-Id: osbc-support-v1", 1), nil, "support.pub"},
		"another test key":                    {realVendor, strings.Replace(realKey, "osbc-support-v1", "test-v7", 1), nil, "support.pub"},
		"no name":                             {realVendor, strings.Replace(realKey, "Key-Id", "Id", 1), nil, "support.pub"},
		"nothing":                             {"", "", nil, "vendor.pub"},
		"the development license in capitals": {strings.ToUpper(dev), realKey, nil, "vendor.pub"},
		"a test medium":                       {dev, test, []string{"OSBC_TEST_RELEASE=1"}, ""},
		"signed with the real key":            {dev, test, []string{"OSBC_TEST_RELEASE=1", "SIGN_VAULT_KEY=osbc-transit/release"}, "test"},
		"anything but 1 is no test":           {dev, test, []string{"OSBC_TEST_RELEASE=0"}, "vendor.pub"},
	} {
		_, run := keyTree(t, c.vendor, c.support)
		out, err := run(c.env, "sh", "packaging/release-keys.sh")
		if (err == nil) != (c.says == "") || c.says == "" && out != "" || !strings.Contains(out, c.says) {
			t.Errorf("%s: %v %q", name, err, out)
		}
	}
}

func TestNoTargetBuildsAReleaseWithTheKeysOfDevelopment(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("no make")
	}
	dev, test := read(t, vendorPub), read(t, testPub)
	version := []string{"OSBC_VERSION=1.2.3", "OSBC_RELEASE_DATE=2026-12-23", "OSBC_MIN_FROM=1.0.0", "RELEASE_PUB=release.pub"}
	_, run := keyTree(t, dev, test)
	_, good := keyTree(t, realVendor, realKey)
	for _, target := range []string{"iso", "osbc-rpm", "sbc-image", "appliance-image"} {
		dry := func(run func([]string, string, ...string) (string, error), args ...string) (string, error) {
			return run(nil, "make", append([]string{"-n", target}, args...)...)
		}
		for _, args := range [][]string{version, append(version[:4:4], "SIGN_VAULT_KEY=osbc-transit/release"), append(version[:4:4], "SIGN_VAULT_KEY=osbc-transit/release", "SIGN_KEY=k"),
			append(version[:4:4], "SIGN_VAULT_KEY=osbc-transit/release", "OSBC_TEST_RELEASE=1"), append(version[:4:4], "SIGN_VAULT_KEY=osbc-transit/release", "OSBC_TEST_ACCESS=1"), {"SIGN_VAULT_KEY=osbc-transit/release"}} {
			if out, err := dry(run, args...); err == nil || strings.Contains(out, "docker build") {
				t.Errorf("make %s %v: not refused: %s", target, args, out)
			}
		}
		for _, args := range [][]string{append(version[:4:4], "SIGN_KEY=k"), append(version[:4:4], "OSBC_TEST_RELEASE=1"), append(version[:4:4], "OSBC_TEST_ACCESS=1")} {
			if out, err := dry(run, args...); err != nil || !strings.Contains(out, "OSBC_TEST_RELEASE=1") {
				t.Errorf("make %s %v: a test medium is not built, or is not marked: %v %s", target, args, err, out)
			}
		}
		if out, err := dry(run); err != nil || strings.Contains(out, "OSBC_TEST_RELEASE=1") {
			t.Errorf("make %s: a development build: %v %s", target, err, out)
		}
		if out, err := dry(good, append(version[:4:4], "SIGN_VAULT_KEY=osbc-transit/release")...); err != nil || strings.Contains(out, "OSBC_TEST_RELEASE=1") {
			t.Errorf("make %s: a release: %v %s", target, err, out)
		}
	}
}

func TestTheISOIsNotBuiltWithTheKeysOfDevelopment(t *testing.T) {
	env := []string{"OSBC_VERSION=1.2.3", "OSBC_RELEASE_DATE=2026-12-23", "OSBC_MIN_FROM=1.0.0", "RELEASE_PUB=release.pub"}
	vault := append(env[:4:4], "SIGN_VAULT_KEY=osbc-transit/release")
	for name, c := range map[string]struct {
		vendor, support string
		env             []string
		says            string
		docker          bool // it came as far as docker
	}{
		"signed with the release key":       {read(t, vendorPub), read(t, testPub), append(vault[:5:5], "LABELS=1|"), "vendor.pub", false},
		"an image that was built as a test": {realVendor, realKey, append(vault[:5:5], "LABELS=1|1"), "not one of a release", true},
		"an image of a development build":   {realVendor, realKey, append(vault[:5:5], "LABELS=|"), "not one of a release", true},
		"a test medium":                     {read(t, vendorPub), read(t, testPub), append(env[:4:4], "SIGN_KEY=k", "LABELS=1|1"), "", true},
	} {
		dir, run := keyTree(t, c.vendor, c.support)
		out, err := run(c.env, "sh", "packaging/iso/build.sh")
		log, _ := os.ReadFile(filepath.Join(dir, "docker.log")) //nolint:gosec // in a folder of the test
		if err == nil || !strings.Contains(out, c.says) || (len(log) > 0) != c.docker || c.says != "" && strings.Contains(string(log), "tag ") {
			t.Errorf("%s: %v %q\n%s", name, err, out, log)
		}
		if c.says == "" && !strings.Contains(string(log), "tag ") { // it went on
			t.Errorf("%s: %s\n%s", name, out, log)
		}
	}
}

// Every program of every image and package is compiled in one stage: nothing gets round it, a bare docker build neither.
func TestTheStageThatCompilesChecksTheKeysFirst(t *testing.T) {
	cf := read(t, "packaging/sbc/Containerfile")
	check, build := strings.Index(cf, `if [ "$OSBC_RELEASE" = 1 ]; then sh packaging/release-keys.sh; fi`), strings.Index(cf, "go build -trimpath")
	if check < 0 || build < check || strings.Index(cf, "AS tools") > check {
		t.Error("the stage \"tools\" does not run release-keys.sh before it compiles")
	}
	if again := strings.Index(cf, `if [ "$OSBC_RELEASE" = 1 ] && [ "$OSBC_TEST_RELEASE" != 1 ]; then go test -count=1 -tags release -run TestReleaseBuilds ./internal/support ./internal/license; fi`); again < check || again > build {
		t.Error("the stage \"tools\" does not run the tests of a release before it compiles")
	}
	if n := strings.Count(cf, " go build "); n != strings.Count(cf, " go build -trimpath") || n != 2 || !strings.Contains(cf, "FROM tools AS installer-build") {
		t.Errorf("%d places compile: each must be of the stage tools", n)
	}
	if !strings.Contains(cf, `LABEL com.tftsr.osbc.release="${OSBC_RELEASE}" com.tftsr.osbc.test="${OSBC_TEST_RELEASE}"`) {
		t.Error("the image does not say what build it is")
	}
	if b := read(t, "packaging/appliance/build.sh"); !strings.Contains(b, "com.tftsr.osbc.test") || !strings.Contains(b, `name="$name-test"`) {
		t.Error("the disk of a test build has a name without -test")
	} else if i := strings.Index(b, `*"|1") OSBC_DOCUMENTATION_NUMBER=allowed ;;`); i < 0 || i > strings.Index(b, "check-appliance.sh\" \"$mnt\"") || !strings.Contains(b, "export OSBC_DOCUMENTATION_NUMBER") {
		t.Error("the disk of a test build with a version is refused for its enterprise number")
	}
	if b := read(t, "packaging/iso/build.sh"); strings.Count(b, `--build-arg "OSBC_TEST_RELEASE=$OSBC_TEST_RELEASE"`) != 1 {
		t.Error("the installer of a test medium is not built as one")
	}
	if b := read(t, "packaging/iso/build.sh"); !strings.Contains(b, `[ "$OSBC_TEST_RELEASE" != 1 ] || test_mark=-test`) || !strings.Contains(b, "$test_mark") {
		t.Error("the manifest of a test medium does not say so")
	}
}
