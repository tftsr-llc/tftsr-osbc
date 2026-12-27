// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// make integration runs the tests of every package that has some. Those of the single sign-on take public images and have a target of their own.
func TestMakeIntegrationKnowsEveryPackage(t *testing.T) {
	_, target, _ := strings.Cut(read(t, "Makefile"), "\nintegration: sbc-image\n")
	target, _, _ = strings.Cut(target, "\n\n")
	const root = "../.."
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, "_integration_test.go") && d.Name() != "integration_test.go" {
			return nil
		}
		pkg, _ := filepath.Rel(root, filepath.Dir(p))
		if pkg = filepath.ToSlash(pkg); pkg != "internal/sso" && !slices.Contains(strings.Fields(target), "./"+pkg+"/...") {
			t.Errorf("make integration leaves out ./%s/...", pkg)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A result that go test has kept is one of another image, or of another day: every command that is written down runs the tests again.
func TestTheCommandsForTheIntegrationTestsRunThem(t *testing.T) {
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		name := "docs/" + filepath.Base(f)
		for i, l := range strings.Split(read(t, name), "\n") {
			if strings.Contains(l, "go test") && strings.Contains(l, "-tags integration") && !strings.Contains(l, "-count=1") {
				t.Errorf("%s:%d: go test -tags integration without -count=1", name, i+1)
			}
		}
	}
}

// The full integration run (make integration) is a manual job on the Gitea runner: it builds and boots privileged containers, so it must
// never start on its own, never run for a pull request (fork or not) and never be a check a merge waits for.
func TestTheGiteaIntegrationJobIsManualAndNeverRequired(t *testing.T) {
	ci := read(t, ".gitea/workflows/ci.yml")
	i := strings.Index(ci, "\n  integration:\n")
	if i < 0 {
		t.Fatal(".gitea/workflows/ci.yml has no integration job")
	}
	job := ci[i+1:]
	// the job is the last one of the file, so everything after its header is its body
	for _, must := range []string{
		"if: github.event_name == 'workflow_dispatch'",
		"timeout-minutes: 120",
		"image: " + harborHost + "golang:",
		"password: ${{ secrets.HARBOR_PULL_PASSWORD }}",
		"sh scripts/ci-fetch-inputs.sh rpms",
		"sh scripts/ci-fetch-inputs.sh rtpengine-src",
		"sh scripts/ci-fetch-inputs.sh ffmpeg-src",
		"OSBC_REQUIRE_DIGESTS: \"1\"",
		"make integration BUILD_INPUTS=harbor",
	} {
		if !strings.Contains(job, must) {
			t.Errorf("the integration job lacks %q", must)
		}
	}
	for _, bad := range []string{"pull_request", "continue-on-error", "|| true", "set -x", "set -eux", "BUILD_INPUTS=public"} {
		if strings.Contains(job, bad) {
			t.Errorf("the integration job contains %q", bad)
		}
	}
	// No trigger other than the manual one may start it: not pull_request_target (which hands secrets to fork code), not a label.
	head := ci[:strings.Index(ci, "\njobs:")]
	if strings.Contains(head, "pull_request_target") || strings.Contains(head, "labeled") {
		t.Error("the workflow triggers on pull_request_target or on a label")
	}
	// A required check is named in the repository settings, not here; the ticket for this job says it is not one. The job must not be a
	// dependency of another job either (needs: integration would tie the required jobs to it).
	if strings.Contains(strings.Replace(ci, job, "", 1), "needs: integration") || strings.Contains(strings.Replace(ci, job, "", 1), "- integration") {
		t.Error("another job waits for the integration job")
	}
}
