// SPDX-License-Identifier: AGPL-3.0-only

// Package hygiene checks the repository's licensing paperwork: the license text, the notices, the contributor
// agreement, the third-party list and the SPDX headers. It holds no production code.
package hygiene

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/clacheck"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

const root = "../.."

// A `pull_request` word that is neither part of a longer name (pull_request_target) nor a field of an expression (github.event.pull_request.number).
var triggersPlainPullRequest = regexp.MustCompile(`(?m)(^|[^.\w-])pull_request([^_\w]|$)`)

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // fixed repository paths
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return string(b)
}

// The legal name of the project owner (an Iowa limited liability company, doing business as TFTSR).
const owner = "The Foundation for Technology Software and Reliability, LLC"

func TestTheLicenseFilesExist(t *testing.T) {
	// The canonical text published at https://www.gnu.org/licenses/agpl-3.0.txt (checked byte for byte).
	sum := sha256.Sum256([]byte(read(t, "LICENSE")))
	if got := hex.EncodeToString(sum[:]); got != "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0" {
		t.Errorf("LICENSE is not the canonical text of the GNU AGPL version 3 (sha256 %s)", got)
	}
	for _, f := range []string{"NOTICE", "CLA.md", "CLA-CORPORATE.md", "CONTRIBUTING.md", "CONTRIBUTORS.md", "TRADEMARKS.md", "THIRD_PARTY_LICENSES.md"} {
		if strings.TrimSpace(read(t, f)) == "" {
			t.Errorf("%s is empty", f)
		}
	}
	if n := read(t, "NOTICE"); !strings.Contains(n, "AGPL-3.0-only") {
		t.Error("NOTICE does not state the license")
	}
	for _, f := range []string{"CLA.md", "CLA-CORPORATE.md"} {
		c := strings.Join(strings.Fields(read(t, f)), " ")
		i := strings.Index(c, "under any license terms")
		if i < 0 {
			t.Errorf("%s must let the Project Owner relicense: that is what makes the commercial license possible", f)
			continue
		}
		// The relicensing grant is to the Project Owner alone: if it also went to every recipient, anyone could use a
		// contribution in a closed product.
		from := i - 400
		if from < 0 {
			from = 0
		}
		if strings.Contains(c[from:i], "every recipient") {
			t.Errorf("%s grants the any-terms license to every recipient, not only the Project Owner", f)
		}
		if !strings.Contains(c, "gives recipients of the Licensed Software no direct license beyond") {
			t.Errorf("%s does not say recipients receive contributions only through the Project Owner's license", f)
		}
		flat := strings.Join(strings.Fields(c), " ")
		if !strings.Contains(flat, owner) {
			t.Errorf("%s does not name the project owner (%q)", f, owner)
		}
		// The agreement must name the owner's entity type and the governing law and venue: no blank is left for anyone to fill in.
		for _, must := range []string{"an Iowa limited liability company", "laws of Iowa", "Buchanan County, Iowa"} {
			if !strings.Contains(flat, must) {
				t.Errorf("%s does not state %q", f, must)
			}
		}
		if !strings.Contains(c, "patent") || !strings.Contains(c, "counterclaim") {
			t.Errorf("%s has no complete patent license", f)
		}
	}
	for _, f := range []string{"NOTICE", "TRADEMARKS.md"} {
		if n := strings.Join(strings.Fields(read(t, f)), " "); !strings.Contains(n, owner) {
			t.Errorf("%s does not name the owner (%q)", f, owner)
		}
	}
	for _, f := range []string{"NOTICE", "TRADEMARKS.md", "CLA.md", "CLA-CORPORATE.md"} {
		if c := read(t, f); strings.Contains(c, "contact address to be added") || strings.Contains(c, "to be filled in") || strings.Contains(c, "exact legal name") {
			t.Errorf("%s still has a blank to fill in", f)
		}
		if !strings.Contains(read(t, f), "support@tftsr.com") && f != "CLA.md" && f != "CLA-CORPORATE.md" {
			t.Errorf("%s does not give the contact address", f)
		}
	}
}

// Every Go file states its license. Files copied from or derived from third-party code must say so with their own
// identifier and are listed in THIRD_PARTY_LICENSES.md instead.
func TestEveryGoFileHasItsSPDXHeader(t *testing.T) {
	skip := func(name string) bool {
		return strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" ||
			strings.HasPrefix(name, "kamailio-run-") || strings.HasPrefix(name, "kamailio-check-") || strings.HasPrefix(name, "kamailio-mode-") ||
			strings.HasPrefix(name, "osbc-root-") || strings.HasPrefix(name, "osbc-deploy-") || strings.HasPrefix(name, "osbc-systemd-")
	}
	count := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skip(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		count++
		f, err := os.Open(p) //nolint:gosec // walking our own repository
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		sc.Scan()
		if first := sc.Text(); first != "// SPDX-License-Identifier: AGPL-3.0-only" {
			t.Errorf("%s: first line is %q, want the AGPL-3.0-only SPDX header", p, first)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count < 10 {
		t.Fatalf("only %d Go files found: the walk is wrong", count)
	}
}

// The RTPEngine spec file is derived from upstream's (GPL-3.0) and stays GPL-3.0-only.
func TestTheDerivedSpecFileKeepsItsOwnLicense(t *testing.T) {
	spec := read(t, "packaging/rtpengine/rtpengine.spec")
	head := spec
	if len(head) > 400 {
		head = head[:400]
	}
	if !strings.Contains(head, "SPDX-License-Identifier: GPL-3.0-only") {
		t.Error("packaging/rtpengine/rtpengine.spec must carry SPDX-License-Identifier: GPL-3.0-only")
	}
	if !strings.Contains(read(t, "THIRD_PARTY_LICENSES.md"), "rtpengine.spec") {
		t.Error("THIRD_PARTY_LICENSES.md must list the derived spec file")
	}
}

func TestTheCodeOwnerIsSet(t *testing.T) {
	co := read(t, ".gitea/CODEOWNERS")
	var rules int
	for _, l := range strings.Split(co, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		// Gitea parses the pattern as a regular expression (so "*" does not even compile there): ".*" is every file.
		re, err := regexp.Compile("^" + f[0] + "$")
		if len(f) < 2 || err != nil || !re.MatchString("internal/render/kamailio.go") || !strings.HasPrefix(f[1], "@") {
			t.Errorf("CODEOWNERS line %q: want a regular expression that matches every file, then '@owner' (use '.* @owner')", l)
		}
		rules++
	}
	if rules == 0 {
		t.Error("CODEOWNERS has no rule")
	}
}

// The module path is the public one, so no internal host name is compiled into binaries or shown in documentation.
func TestTheModulePathIsThePublicOne(t *testing.T) {
	first := strings.SplitN(read(t, "go.mod"), "\n", 2)[0]
	if first != "module github.com/tftsr-llc/tftsr-osbc" {
		t.Errorf("go.mod starts %q, want the public module path", first)
	}
}

// Every third-party Go module we depend on appears in THIRD_PARTY_LICENSES.md, in a row that names it in backquotes and the version go.mod pins.
func TestEveryGoModuleIsListed(t *testing.T) {
	mod := read(t, "go.mod")
	list := read(t, "THIRD_PARTY_LICENSES.md")
	inBlock := false
	for _, l := range strings.Split(mod, "\n") {
		l = strings.TrimSpace(l)
		var path string
		switch {
		case l == "require (":
			inBlock = true
			continue
		case l == ")":
			inBlock = false
			continue
		case strings.HasPrefix(l, "require "):
			path = strings.Fields(strings.TrimPrefix(l, "require "))[0]
		case inBlock && l != "" && !strings.HasPrefix(l, "//"):
			path = strings.Fields(l)[0]
		}
		if path == "" {
			continue
		}
		f := strings.Fields(strings.TrimPrefix(l, "require "))
		var row string
		for _, line := range strings.Split(list, "\n") {
			if strings.Contains(line, "`"+path+"`") {
				row = line
			}
		}
		switch {
		case row == "":
			t.Errorf("go.mod requires %s but THIRD_PARTY_LICENSES.md does not list it", path)
		case len(f) < 2 || !regexp.MustCompile(`(^|[^0-9A-Za-z.])`+regexp.QuoteMeta(f[1])+`($|[^0-9A-Za-z.])`).MatchString(row):
			t.Errorf("THIRD_PARTY_LICENSES.md lists %s at another version than go.mod's", path)
		}
	}
}

func TestTheImageBillOfMaterialsListsWhatWeShip(t *testing.T) {
	bom := read(t, "docs/bom/osbc-sbc-image-rpms.tsv")
	for _, pkg := range []string{"\nkamailio\t", "\nngcp-rtpengine\t", "\nrocky-release\t", "\nchrony\t"} {
		if !strings.Contains(bom, pkg) {
			t.Errorf("the image bill of materials lacks %q", strings.TrimSpace(pkg))
		}
	}
}

// Placeholders and drafts that must be gone before anything is published or any outside contribution is accepted.
// Run with `make release-check` (OSBC_RELEASE=1) before publishing; skipped otherwise because today they are all still there.
func TestReleaseBlockers(t *testing.T) {
	if os.Getenv("OSBC_RELEASE") != "1" {
		t.Skip("release check: set OSBC_RELEASE=1")
	}
	for _, f := range []string{"CLA.md", "CLA-CORPORATE.md", "TRADEMARKS.md", "NOTICE", "CONTRIBUTORS.md", "THIRD_PARTY_LICENSES.md"} {
		c := read(t, f)
		for _, bad := range []string{"to be filled in", "to be confirmed", "to be added", "DRAFT", "Outside contributions are not being accepted"} {
			if strings.Contains(c, bad) {
				t.Errorf("%s still contains %q", f, bad)
			}
		}
	}
	if !pen.Registered() {
		t.Errorf("the enterprise number is %s, which is reserved for documentation (RFC 5612): a release needs the product's own number from IANA in internal/pen/pen.go", pen.Number)
	}
	if strings.Contains(read(t, "CONTRIBUTING.md"), "Outside contributions are not being accepted") {
		t.Error("CONTRIBUTING.md still says outside contributions are not accepted")
	}
	internal := "gogs." + "tftsr.com" // built from parts so this file does not match its own scan
	// Only files git tracks are public: leftovers of an interrupted test run (ignored files, compiled helper binaries) are not.
	out, err := exec.CommandContext(context.Background(), "git", "-C", root, "ls-files", "-z").Output() //nolint:gosec // fixed arguments
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		b, rerr := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // our own tracked files
		// The project's own Gitea address is named where contributors are sent (TestTheGiteaAddressIsNamedOnlyWhereContributorsAreSentThere checks where).
		if name == "CONTRIBUTING.md" || name == "README.md" {
			continue
		}
		if rerr == nil && strings.Contains(string(b), internal) {
			t.Errorf("%s still names the internal Gitea host", name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".github", "CODEOWNERS")); err != nil {
		t.Error(".github/CODEOWNERS (the owner's GitHub handle) must exist before the mirror is created")
	}
}

// The CLA check must judge a pull request by rules the pull request cannot change. On a plain `pull_request` event the
// workflow file itself comes from the pull request, so a fork could replace the check with `run: true`: the job must use
// `pull_request_target` (the workflow definition comes from the default branch), which is safe here precisely because
// it checks out nothing from the pull request. It fetches the default branch, never the pull request's own commit, merge ref or head.
func TestTheContributorCheckRunsTheTrustedBranch(t *testing.T) {
	for wf, lists := range map[string]string{".gitea/workflows/cla.yml": "-dir cla/gitea", ".github/workflows/cla.yml": "-dir cla/github"} {
		w := read(t, wf)
		// The one thing taken from the pull request: its head commit id, through env, so the run is tied to the commit it was triggered for.
		if !strings.Contains(w, "HEAD_SHA: ${{ github.event.pull_request.head.sha }}") || !strings.Contains(w, `-head-sha "$HEAD_SHA"`) {
			t.Errorf("%s does not tie the run to the head commit", wf)
		}
		// Exactly one use of the head sha expression (the env line) and exactly two mentions of HEAD_SHA (that line and the -head-sha argument):
		// any other use could fetch or check out the pull request's code.
		if strings.Count(w, "github.event.pull_request.head.sha") != 1 || strings.Count(w, "HEAD_SHA") != 2 {
			t.Errorf("%s uses the pull request's head sha (or $HEAD_SHA) more than the check needs", wf)
		}
		// The only trigger is pull_request_target: a bare `pull_request` anywhere (any layout of the on: block) would read the workflow from the PR.
		if triggersPlainPullRequest.MatchString(w) {
			t.Errorf("%s mentions the plain pull_request event: the check could be replaced by the pull request's own workflow", wf)
		}
		w = strings.ReplaceAll(w, "github.event.pull_request.head.sha", "")
		for _, must := range []string{"pull_request_target", "default_branch", lists, "cmd/cla-check"} {
			if !strings.Contains(w, must) {
				t.Errorf("%s lacks %q", wf, must)
			}
		}
		for _, never := range []string{"GITHUB_SHA", "github.sha", "head_ref", "pull_request.head", "refs/pull/", "github.event.pull_request.head", "actions/checkout", "issue_comment"} {
			if strings.Contains(w, never) {
				t.Errorf("%s uses %q: the check could run, or be replaced by, the pull request's own copy", wf, never)
			}
		}
	}
	if !strings.Contains(read(t, ".github/workflows/cla.yml"), "github.com") {
		t.Error("the GitHub workflow must only run on GitHub (Gitea reads that directory too)")
	}
}

// The words a contributor must write, the version and the lists agree with each other.
func TestTheCLAVersionAndTheAcceptanceSentenceAgree(t *testing.T) {
	ver := strings.TrimSpace(read(t, "cla/VERSION"))
	if ver == "" {
		t.Fatal("cla/VERSION is empty")
	}
	sentence := "I have read the CLA (individual, version " + ver + ") and I agree."
	for _, f := range []string{"CONTRIBUTING.md", "CLA.md"} {
		if !strings.Contains(strings.Join(strings.Fields(read(t, f)), " "), sentence) {
			t.Errorf("%s does not give the acceptance sentence for version %s: %q", f, ver, sentence)
		}
	}
	for _, f := range []string{"CLA.md", "CLA-CORPORATE.md"} {
		if !strings.Contains(read(t, f), "version "+ver) {
			t.Errorf("%s does not say it is version %s", f, ver)
		}
	}
	for _, f := range []string{"cla/gitea/signatories.txt", "cla/gitea/corporate.txt", "cla/gitea/exempt.txt", "cla/github/signatories.txt", "cla/github/corporate.txt", "cla/github/exempt.txt"} {
		fh, err := os.Open(filepath.Join(root, f)) //nolint:gosec // fixed repository paths
		if err != nil {
			t.Fatal(err)
		}
		_, perr := clacheck.ParseList(fh)
		_ = fh.Close()
		if perr != nil {
			t.Errorf("%s: %v", f, perr)
		}
	}
}

// On a self-hosted Gitea the runner reports its own in-cluster address (plain http) as github.server_url, and the check
// refuses a non-https API address because it sends a token. The Gitea workflow therefore takes the public https API
// address from a repository variable set in Gitea's settings (so no host name sits in this public repository), and the
// tool fails closed when the variable is empty.
func TestTheGiteaCheckTakesItsAPIAddressFromAVariable(t *testing.T) {
	w := read(t, ".gitea/workflows/cla.yml")
	if !strings.Contains(w, "API_URL: ${{ vars.CLA_API_URL }}") {
		t.Error(".gitea/workflows/cla.yml must take API_URL from the repository variable CLA_API_URL")
	}
	if strings.Contains(w, "server_url }}/api/v1") {
		t.Error(".gitea/workflows/cla.yml builds the API address from github.server_url, which is plain http on a self-hosted runner")
	}
}

// Until the isolated runner described in docs/PUBLIC-MIRROR.md section 3 is built and tested, everything GitHub runs
// uses GitHub-hosted runners, so no contributor code touches the project's own machines. The rules are deliberately
// strict and line-based (no YAML library: the one third-party Go dependency is for Ed448 signatures), so anything unusual fails:
// every job names one plain allow-listed runner, uses no job-level `uses:` (a reusable workflow elsewhere would hide its
// own runners), every action is pinned to a full commit id, every checkout drops its credentials, the token is read-only
// (`permissions:` only at the top level, never `write`), and no secret but the job token is mentioned.
// (A fork pull request runs its OWN copy of these files and of this test, so this guard is for the owner's edits; what
// keeps fork code off the project's machines is that no self-hosted runner is registered to the organisation or the
// repository, and what rejects a fork that rewrites the checks is the import tool: see docs/PUBLIC-MIRROR.md.)
var (
	allowedRunner = regexp.MustCompile(`^    runs-on: (ubuntu-24\.04|ubuntu-latest)$`)
	jobKey        = regexp.MustCompile(`^  [A-Za-z0-9_-]+:\s*(#.*)?$`)
	pinnedAction  = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}( +#.*)?$`)
)

func checkGitHubWorkflow(text string) []string {
	var bad []string
	lines := strings.Split(text, "\n")
	inJobs, jobs, runners, checkouts, noPersist := false, 0, 0, 0, 0
	for _, l := range lines {
		trim := strings.TrimSpace(l)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if len(l) > 0 && l[0] != ' ' {
			inJobs = strings.HasPrefix(l, "jobs:")
		}
		if inJobs && jobKey.MatchString(l) {
			jobs++
		}
		switch {
		case strings.Contains(l, "runs-on"):
			if allowedRunner.MatchString(l) {
				runners++
			} else {
				bad = append(bad, "runs-on is not exactly one allow-listed GitHub-hosted runner: "+trim)
			}
		case strings.HasPrefix(l, "    uses:"):
			bad = append(bad, "a job-level uses: (a reusable workflow) is not allowed: "+trim)
		}
		if strings.Contains(l, "self-hosted") {
			bad = append(bad, "mentions a self-hosted runner: "+trim)
		}
		if i := strings.Index(l, "uses:"); i >= 0 && !strings.HasPrefix(l, "    uses:") {
			ref := strings.TrimSpace(l[i+5:])
			if !pinnedAction.MatchString(ref) {
				bad = append(bad, "action not pinned to a full commit id: "+ref)
			}
			if strings.HasPrefix(ref, "actions/checkout@") {
				checkouts++
			}
		}
		if strings.Contains(l, "persist-credentials: false") {
			noPersist++
		}
		if strings.Contains(l, "permissions:") && l[0] == ' ' {
			bad = append(bad, "permissions: below the top level (a job could widen the token): "+trim)
		}
		if strings.Contains(l, "write") && (strings.Contains(l, "permissions") || strings.HasPrefix(trim, "contents:") || strings.HasPrefix(trim, "pull-requests:") || strings.HasPrefix(trim, "actions:") || strings.HasPrefix(trim, "id-token:")) {
			bad = append(bad, "write permission: "+trim)
		}
		if strings.Contains(strings.ReplaceAll(l, "secrets.GITHUB_TOKEN", ""), "secrets") {
			bad = append(bad, "mentions a secret other than the job token: "+trim)
		}
	}
	if jobs == 0 || runners != jobs {
		bad = append(bad, fmt.Sprintf("%d job(s) but %d allow-listed runs-on line(s): every job needs exactly one", jobs, runners))
	}
	if noPersist != checkouts {
		bad = append(bad, "every actions/checkout must set persist-credentials: false")
	}
	if !strings.Contains(text, "\npermissions:\n  contents: read\n") {
		bad = append(bad, "no top-level read-only permissions block")
	}
	return bad
}

func TestTheWorkflowGuardRejectsWhatItMust(t *testing.T) {
	base := "name: x\non:\n  pull_request: {}\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n        with:\n          persist-credentials: false\n"
	if bad := checkGitHubWorkflow(base); len(bad) != 0 {
		t.Fatalf("the reference workflow must pass, got %v", bad)
	}
	mutations := map[string]string{
		"a runner list":           strings.Replace(base, "runs-on: ubuntu-24.04", "runs-on: [linux, x64]", 1),
		"a runner group":          strings.Replace(base, "    runs-on: ubuntu-24.04\n", "    runs-on:\n      group: internal\n", 1),
		"an expression":           strings.Replace(base, "runs-on: ubuntu-24.04", "runs-on: ${{ matrix.os }}", 1),
		"a custom ubuntu label":   strings.Replace(base, "ubuntu-24.04", "ubuntu-mine", 1),
		"a trailing comment":      strings.Replace(base, "runs-on: ubuntu-24.04", "runs-on: ubuntu-24.04 # ok", 1),
		"a self-hosted word":      base + "      - run: echo self-hosted\n",
		"a second unrunnered job": base + "  b:\n    steps: []\n",
		"a reusable workflow":     base + "  b:\n    uses: other/repo/.github/workflows/x.yml@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
		"an unpinned action":      strings.Replace(base, "@3d3c42e5aac5ba805825da76410c181273ba90b1", "@v7", 1),
		"kept credentials":        strings.Replace(base, "persist-credentials: false", "fetch-depth: 1", 1),
		"a job-level permissions": strings.Replace(base, "    timeout-minutes: 5\n", "    permissions: write-all\n    timeout-minutes: 5\n", 1),
		"a write scope":           strings.Replace(base, "contents: read", "contents: write", 1),
		"a secret":                base + "      - run: echo ${{ secrets.DEPLOY_KEY }}\n",
		"a secrets map":           base + "      - run: echo ${{ toJSON(secrets) }}\n",
		"no permissions block":    strings.Replace(base, "permissions:\n  contents: read\n", "", 1),
	}
	for name, w := range mutations {
		if bad := checkGitHubWorkflow(w); len(bad) == 0 {
			t.Errorf("the guard accepts a workflow with %s", name)
		}
	}
}

func TestGitHubWorkflowsUseGitHubHostedRunnersOnly(t *testing.T) {
	var files []string
	for _, ext := range []string{"yml", "yaml"} { // GitHub runs both
		m, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*."+ext))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatal("no GitHub workflows found")
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // our own workflow files
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range checkGitHubWorkflow(string(b)) {
			t.Errorf("%s: %s", filepath.Base(f), msg)
		}
	}
	ci := read(t, ".github/workflows/ci.yml")
	for _, must := range []string{"  pull_request: {}", "timeout-minutes:", "concurrency:", "cancel-in-progress: true"} {
		if !strings.Contains(ci, must) {
			t.Errorf(".github/workflows/ci.yml does not contain %q", must)
		}
	}
	if strings.Contains(ci, "pull_request_target") {
		t.Error(".github/workflows/ci.yml runs contributor code: it must not use pull_request_target")
	}
}

// The image carries the license texts of what it ships: Kamailio's COPYING (the Kamailio package installs no license file),
// the MIT notice of the Duktape engine compiled into its JavaScript module, RTPEngine's GPL-3.0, and our own license files.
// The Containerfile must install each of them in /usr/share/licenses/osbc/.
func TestTheImageInstallsItsLicenseTexts(t *testing.T) {
	texts := map[string][]string{
		"packaging/licenses/kamailio-COPYING":    {"GNU GENERAL PUBLIC LICENSE", "Version 2, June 1991", "The GPL applies to this copy of Kamailio software"},
		"packaging/licenses/duktape-LICENSE.txt": {"Permission is hereby granted, free of charge", "Copyright (c) 2013-present by Duktape authors", "THE SOFTWARE IS PROVIDED \"AS IS\""},
		"packaging/licenses/rtpengine-LICENSE":   {"GNU GENERAL PUBLIC LICENSE", "Version 3, 29 June 2007"},
		"packaging/licenses/circl-LICENSE":       {"Copyright (c) 2019 Cloudflare. All rights reserved.", "Redistribution and use in source and binary forms", "Neither the name of Cloudflare"},
		"packaging/licenses/x-crypto-LICENSE":    {"Copyright 2009 The Go Authors.", "Redistribution and use in source and binary forms", "Neither the name of Google LLC"},
		"packaging/licenses/README.md":           {"Kamailio", "Duktape", "RTPEngine", "circl", "golang.org/x/crypto", "support@tftsr.com"},
	}
	for f, must := range texts {
		c := read(t, f)
		for _, m := range must {
			if !strings.Contains(c, m) {
				t.Errorf("%s does not contain %q", f, m)
			}
		}
	}
	cf, err := imagesteps.Text(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{"COPY packaging/licenses/kamailio-COPYING /usr/share/licenses/osbc/", "COPY LICENSE /usr/share/licenses/osbc/", "COPY NOTICE /usr/share/licenses/osbc/", "COPY THIRD_PARTY_LICENSES.md /usr/share/licenses/osbc/"} {
		if !strings.Contains(cf, must) {
			t.Errorf("the Containerfile does not contain %q", must)
		}
	}
}

// The three upstream texts are pinned by hash, so a truncated or edited copy fails (the Duktape file's first three lines say
// where the text came from and are not part of it).
func TestTheUpstreamLicenseTextsAreUnaltered(t *testing.T) {
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	body := func(f string) []byte { return []byte(read(t, f)) }
	duk := strings.SplitN(read(t, "packaging/licenses/duktape-LICENSE.txt"), "\n", 4)
	pins := map[string]string{
		"packaging/licenses/kamailio-COPYING":    "baabeacd717907c24379807d4813f1e71a976d1cd5e46c8a71ea8a509fc38a4f",
		"packaging/licenses/rtpengine-LICENSE":   "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903",
		"packaging/licenses/duktape-LICENSE.txt": "a8ee32cb3d241dc71d5ec53c2a30641745435c2b6c4daaa24222210149a907e5",
	}
	for f, want := range pins {
		b := body(f)
		if strings.HasSuffix(f, "duktape-LICENSE.txt") {
			b = []byte(duk[3])
		}
		if got := sum(b); got != want {
			t.Errorf("%s has sha256 %s, want %s (it must stay an unaltered copy of upstream's text)", f, got, want)
		}
	}
}

// A public repository needs somewhere to send a vulnerability report.
func TestTheSecurityPolicyNamesWhereToReport(t *testing.T) {
	c := read(t, "SECURITY.md")
	for _, must := range []string{"support@tftsr.com", "Report a vulnerability", "do not open a public issue"} {
		if !strings.Contains(strings.ToLower(c), strings.ToLower(must)) {
			t.Errorf("SECURITY.md does not contain %q", must)
		}
	}
}

// A failed CI run must say which tests failed without anyone having to download the log (the log of a job needs a login;
// annotations do not).
func TestTheIntegrationJobReportsWhichTestsFailed(t *testing.T) {
	ci := read(t, ".github/workflows/ci.yml")
	for _, want := range []string{"if: failure()", "scripts/ci-annotate-failures.sh integration.log", "scripts/ci-annotate-failures.sh unit.log"} {
		if !strings.Contains(ci, want) {
			t.Errorf(".github/workflows/ci.yml does not contain %q", want)
		}
	}
}

// A pipe into tee hides the test command's failure unless pipefail is on. It is part of the command itself, not of the step's
// shell setting, so deleting a `shell:` line cannot turn a failing suite into a passing job.
func TestEveryPipeIntoTeeInTheWorkflowsSetsPipefailOnTheSameLine(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, ".github/workflows/*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	piped := 0
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // repository paths from a glob
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "| tee") {
				piped++
				if !strings.Contains(l, "set -o pipefail;") {
					t.Errorf("%s: a pipe into tee without `set -o pipefail;` on the same line: %s", filepath.Base(f), strings.TrimSpace(l))
				}
			}
		}
	}
	if piped == 0 {
		t.Error("the integration step no longer tees its output: nothing to annotate from")
	}
}

func annotate(t *testing.T, log string, create bool) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "integration.log")
	if create {
		if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), "sh", filepath.Join(root, "scripts/ci-annotate-failures.sh"), path).Output() //nolint:gosec // fixed script, temp file argument
	return string(out), err
}

func TestTheAnnotationScriptNamesFailedTestsAndSuites(t *testing.T) {
	out, err := annotate(t, "ok  \tpkg/a\t1.0s\n--- FAIL: TestOne (2.00s)\n    --- FAIL: TestOne/sub_case (0.10s)\nFAIL\tgithub.com/x/y\t12.3s\n", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"::error title=failed test::TestOne\n", "::error title=failed test::TestOne/sub_case\n", "::error title=suite::FAIL github.com/x/y 12.3s\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// The first lines a failed test printed say why it failed; without them a failure seen only through annotations cannot be told from
// a flake. They go out as annotations of ours, cut to the safe alphabet like the rest.
func TestTheAnnotationScriptCarriesTheFirstLinesOfAFailedTestsMessage(t *testing.T) {
	out, err := annotate(t, "--- FAIL: TestOne (2.00s)\n    one_test.go:57: git fetch: exit status 128: fatal: bad object ::error::x %0A\n    second line\n    third\n    fourth\n--- FAIL: TestTwo (1s)\n", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"::error title=detail TestOne::one_test.go 57 git fetch exit status 128 fatal bad object error x 0A\n", "::error title=detail TestOne::second line\n", "::error title=detail TestOne::third\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "fourth") {
		t.Errorf("only the first three lines of a test's message are reported:\n%s", out)
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(l, "::error title=") {
			t.Errorf("line %q is not one of our annotations", l)
		}
	}
}

// Cases where there is no failed test line: a timeout and a build failure are exactly when the suite line matters.
func TestTheAnnotationScriptStillReportsTheSuiteWhenNoTestIsNamed(t *testing.T) {
	for name, log := range map[string]string{
		"timeout":      "panic: test timed out after 75m0s\nFAIL\tgithub.com/x/y\t4500.1s\n",
		"build failed": "FAIL\tgithub.com/x/y [build failed]\n",
	} {
		out, err := annotate(t, log, true)
		if err != nil || !strings.Contains(out, "::error title=suite::") {
			t.Errorf("%s: want a suite annotation, got %q (%v)", name, out, err)
		}
	}
}

// Whatever the log holds, every line the script prints is one annotation of ours: nothing can start another workflow command.
func TestTheAnnotationScriptCannotBeUsedToInjectWorkflowCommands(t *testing.T) {
	hostile := []string{
		"--- FAIL: \r::warning file=README.md::spoof\n",
		"--- FAIL: Evil::error::x\n",
		"--- FAIL: %0A::stop-commands::x\n",
		"--- FAIL: \t::warning::tab\n",
		"FAIL\r::warning::spoof\n",
		"panic: x\r\n::error::forged\n",
		"    --- FAIL: \x1b[31m::error::colour\n",
	}
	out, err := annotate(t, strings.Join(hostile, ""), true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out, "\r\x1b%") {
		t.Errorf("control or escape characters survive: %q", out)
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "::error title=failed test::") && !strings.HasPrefix(line, "::error title=suite::") {
			t.Errorf("a line that is not one of our annotations: %q", line)
		}
		// after our fixed prefix the text holds no workflow-command marker
		if i := strings.Index(line, "::error title="); i == 0 {
			rest := line[strings.Index(line[len("::error title="):], "::")+len("::error title=")+2:]
			if strings.Contains(rest, "::") {
				t.Errorf("a command marker inside the message: %q", line)
			}
		}
	}
}

func TestTheAnnotationScriptIsQuietWithoutALog(t *testing.T) {
	out, err := annotate(t, "", false)
	if err != nil || out != "" {
		t.Errorf("a missing log must give no output and exit 0, got %q (%v)", out, err)
	}
}

func TestTheAnnotationScriptCapsWhatItPrints(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&b, "--- FAIL: TestMany%d (0.01s)\n", i)
	}
	b.WriteString("FAIL\tgithub.com/x/y\t1.0s\n")
	out, err := annotate(t, b.String(), true)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "title=failed test"); n != 50 {
		t.Errorf("want 50 failed-test annotations, got %d", n)
	}
	if !strings.Contains(out, "title=suite") {
		t.Error("the suite annotation was lost to the cap (a closed pipe stopped the script)")
	}
}

// A release tag runs the release check (the development vendor key is refused there), pinned to the same image as ci.yml.
func TestAReleaseTagRunsTheReleaseCheck(t *testing.T) {
	wf, ci := []byte(read(t, ".gitea/workflows/release-check.yml")), []byte(read(t, ".gitea/workflows/ci.yml"))
	for _, want := range []string{`- "v*"`, "make release-check VERSION=", "RELEASE_DATE=", "creatordate", "grep -qE"} {
		if !strings.Contains(string(wf), want) {
			t.Errorf("release-check.yml lacks %q", want)
		}
	}
	image := regexp.MustCompile(`image: (\S*golang:\S+@sha256:[0-9a-f]{64})`)
	a, b := image.FindSubmatch(wf), image.FindSubmatch(ci)
	if a == nil || b == nil || string(a[1]) != string(b[1]) {
		t.Error("the release check does not run in the digest-pinned image of ci.yml")
	}
}

// Every place that starts a program says, on the same line, why the call is safe (arguments are a list, never a shell string):
// //nolint:gosec // <reason>. A new one without it fails here before it reaches the linter's allow list.
func TestEveryProgramStartedHasItsReason(t *testing.T) {
	call := regexp.MustCompile(`\bexec\.Command(Context)?\(`)
	reason := regexp.MustCompile(`//nolint:gosec // \S`)
	n := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // a path of this walk
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			if call.MatchString(line) && !strings.HasPrefix(strings.TrimSpace(line), "//") {
				n++
				if !reason.MatchString(line) {
					t.Errorf("%s:%d starts a program without //nolint:gosec // <reason>", p, i+1)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("the scan found no exec call: it looks in the wrong place")
	}
}

// The appliance image (packaging/appliance) is built on top of the product image, and nothing else builds it: a change that breaks it
// (a module looked up in the build host's kernel, a missing build argument) passed every check and showed only when someone built a
// disk. The CI builds it from the product image, on a GitHub-hosted x86 runner (the architecture of the product).
func TestCIBuildsTheApplianceImage(t *testing.T) {
	mk := read(t, "Makefile")
	if !regexp.MustCompile(`(?m)^appliance-image: sbc-image\n\tdocker build [^\n]*--platform linux/amd64[^\n]*--build-arg PRODUCT_IMAGE=osbc-sbc:dev[^\n]*-f packaging/appliance/Containerfile packaging$`).MatchString(mk) {
		t.Error("the Makefile has no appliance-image target that builds packaging/appliance/Containerfile from the product image")
	}
	ci := read(t, ".github/workflows/ci.yml")
	if !regexp.MustCompile(`(?m)^  appliance:\n`).MatchString(ci) || !strings.Contains(ci, "run: make appliance-image") {
		t.Error(".github/workflows/ci.yml has no appliance job that runs make appliance-image")
	}
}

// The build copies go.sum, not "go.sum if there is one": a build without it would not check the modules' hashes.
func TestTheContainerfileRequiresGoSum(t *testing.T) {
	cf := read(t, "packaging/sbc/Containerfile")
	if !strings.Contains(cf, "COPY go.mod go.sum ./") || strings.Contains(cf, "go.sum*") {
		t.Error("the Containerfile must copy go.sum as a required file")
	}
	if _, err := os.Stat(filepath.Join(root, "go.sum")); err != nil {
		t.Error("go.sum is missing")
	}
}

// The check of a release makes every cut of power, where the normal run of the tests has a sample. The workflow of a release tag runs that target.
func TestTheReleaseCheckMakesEveryCut(t *testing.T) {
	_, recipe, _ := strings.Cut(read(t, "Makefile"), "\nrelease-check:\n")
	var steps []string
	for _, l := range strings.Split(recipe, "\n") {
		if !strings.HasPrefix(l, "\t") {
			break
		}
		steps = append(steps, strings.TrimPrefix(l, "\t"))
	}
	if !slices.Contains(steps, "OSBC_EVERY_CUT=1 go test -count=1 -run '^TestEveryCutEndsWhole$$' ./internal/console/host") {
		t.Errorf("make release-check does not make every cut: %q", steps)
	}
	// a -run that finds no test is no failure, and neither is a variable that nothing reads
	test := read(t, "internal/console/host/journal_test.go")
	for _, want := range []string{"\nfunc TestEveryCutEndsWhole(t *testing.T) {\n", `os.Getenv("OSBC_EVERY_CUT")`} {
		if !strings.Contains(test, want) {
			t.Errorf("journal_test.go lacks %q", want)
		}
	}
	if strings.Contains(read(t, ".gitea/workflows/release-check.yml"), "continue-on-error") {
		t.Error("a release goes on when its check fails")
	}
}
