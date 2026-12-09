// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fakeMake = `#!/bin/sh
echo "make $*" >> "$FAKE_LOG"
echo "RTPENGINE_VERSION=$RTPENGINE_VERSION" >> "$FAKE_LOG"
[ "${FAKE_MAKE_RC:-0}" = 0 ] || exit "$FAKE_MAKE_RC"
printf 'ELF' > "$2/nft_rtpengine.ko"
`

// fakeModinfo answers the vermagic of the module with the release the test chooses.
const fakeModinfo = `#!/bin/sh
echo "${FAKE_VERMAGIC:-5.14.0-741.29.1.el9_9.x86_64 SMP preempt mod_unload modversions}"
`

type kmodFixture struct {
	bin, kernels, src, out, log string
}

func newKmodFixture(t *testing.T, release string) kmodFixture {
	t.Helper()
	root := t.TempDir()
	f := kmodFixture{
		bin:     filepath.Join(root, "bin"),
		kernels: filepath.Join(root, "kernels"),
		src:     filepath.Join(root, "ngcp-rtpengine-kmod-26.3.1.5"),
		out:     filepath.Join(root, "out"),
		log:     filepath.Join(root, "log"),
	}
	for _, d := range []string{f.bin, filepath.Join(f.kernels, release, "include"), f.src, f.out} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"make": fakeMake, "modinfo": fakeModinfo} {
		if err := os.WriteFile(filepath.Join(f.bin, name), []byte(body), 0o755); err != nil { //nolint:gosec // G306: fake make and modinfo must be executable; the directory is t.TempDir()
			t.Fatal(err)
		}
	}
	for _, name := range []string{"Makefile", "gen-rtpengine-kmod-flags", "nft_rtpengine.c", "nft_rtpengine.h"} {
		if err := os.WriteFile(filepath.Join(f.src, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f kmodFixture) run(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "sh", append([]string{"kmod-build.sh"}, args...)...) //nolint:gosec // G204: fixed script name, test-only arguments
	cmd.Env = append([]string{
		"PATH=" + f.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_LOG=" + f.log,
		"KMOD_KERNELS_DIR=" + f.kernels,
	}, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

const testRelease = "5.14.0-741.29.1.el9_9.x86_64"

func TestTheModuleIsBuiltForTheKernelAndItsVersion(t *testing.T) {
	f := newKmodFixture(t, testRelease)
	out, code := f.run(t, nil, testRelease, f.src, f.out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	log, _ := os.ReadFile(f.log)
	for _, want := range []string{"make -C ", "KSRC=" + filepath.Join(f.kernels, testRelease), "KERNELRELEASE=" + testRelease, "modules", "RTPENGINE_VERSION=26.3.1.5"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("the build does not say %q:\n%s", want, log)
		}
	}
	if b, err := os.ReadFile(filepath.Join(f.out, "kernel-release")); err != nil || strings.TrimSpace(string(b)) != testRelease {
		t.Fatalf("kernel-release: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(f.out, "nft_rtpengine.ko")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.src, "nft_rtpengine.ko")); err == nil {
		t.Error("the build wrote into the source package")
	}
}

func TestTheBuildRefusesWhatItCannotCheck(t *testing.T) {
	cases := []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{"no arguments", nil, nil, "usage"},
		{"no kernel-devel", []string{"5.14.0-999.el9.x86_64"}, nil, "the kernel-devel of 5.14.0-999.el9.x86_64 is not installed"},
		{"a release with a slash", []string{"../5.14", "SRC", "OUT"}, nil, "not a kernel release"},
		{"a module for another kernel", []string{testRelease, "SRC", "OUT"}, []string{"FAKE_VERMAGIC=5.14.0-1.el9.x86_64 SMP mod_unload"}, "not for " + testRelease},
		{"make fails", []string{testRelease, "SRC", "OUT"}, []string{"FAKE_MAKE_RC=2"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newKmodFixture(t, testRelease)
			args := c.args
			if len(args) == 3 && args[1] == "SRC" {
				args = []string{args[0], f.src, f.out}
			}
			if len(args) == 1 {
				args = []string{"5.14.0-999.el9.x86_64", f.src, f.out}
			}
			if c.name == "no arguments" {
				args = nil
			}
			out, code := f.run(t, c.env, args...)
			if code == 0 {
				t.Fatalf("accepted: %s", out)
			}
			if c.want != "" && !strings.Contains(out, c.want) {
				t.Errorf("want %q in %q", c.want, out)
			}
		})
	}
}
