// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // the OpenPGP v4 fingerprint is defined as SHA-1; it names a key, it does not protect anything
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The RPM and source inputs (docs/BUILD-INPUTS.md section 7): every package that goes into an image comes from ONE snapshot image in the
// owner's Harbor (packaging/rpms.digest), made from packaging/rpms.list by packaging/rpms/resolve.sh, with every RPM's signature checked
// against keys committed in packaging/rpm-keys and pinned by fingerprint. packaging/rpms.lock names every RPM and its sha256. The
// Containerfiles install ONLY through packaging/rpms/install.sh, from the snapshot, with no repository and no network. The RTPEngine
// source is its own image (packaging/rtpengine-src.digest, packaging/rtpengine-src.lock): there is no git clone.

// pendingDigest stands in for an image the owner has not pushed yet (packaging/*.digest says digest=PENDING). It is a well-formed digest
// that no registry has, so a build that uses it fails at the pull.
const pendingDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// digestsRequired is true when a PENDING digest must fail the tests: a release check, or CI on the branch that is about to be merged.
func digestsRequired() bool {
	return os.Getenv("OSBC_RELEASE") == "1" || os.Getenv("OSBC_REQUIRE_DIGESTS") == "1"
}

var (
	repoNetworkKey = regexp.MustCompile(`(?im)^\s*(baseurl|mirrorlist|metalink)\s*=\s*(\S*)`)
	networkScheme  = regexp.MustCompile(`(?i)^(https?|ftp)://`)
	rpmNVRA        = regexp.MustCompile(`^[A-Za-z0-9_.+-]+-[A-Za-z0-9_.+~^]+-[A-Za-z0-9_.+~^]+\.(x86_64|noarch)$`)
	directInstall  = regexp.MustCompile(`\b(dnf|yum|microdnf)\b[^\n]*\b(install|localinstall|reinstall|upgrade|update)\b`)
	rpmInstall     = regexp.MustCompile(`\brpm\s+(-[a-zA-Z]*[iU][a-zA-Z]*|--install|--upgrade)\b`)
	repoAdders     = regexp.MustCompile(`config-manager|--add-repo|yum\.repos\.d|epel-release|--enablerepo|\.repo\b`)
	snapshotSet    = regexp.MustCompile(`rpms/install\.sh\s+([a-z][a-z0-9,-]*)`)
)

// checkRepoFile returns the lines of a dnf/yum repository file that reach for the network.
func checkRepoFile(text string) []string {
	var bad []string
	for _, m := range repoNetworkKey.FindAllStringSubmatch(text, -1) {
		v := m[2]
		if m[1] == "metalink" || m[1] == "mirrorlist" || networkScheme.MatchString(v) {
			bad = append(bad, strings.TrimSpace(m[0]))
		}
	}
	return bad
}

// joinContinuations folds a Containerfile's backslash continuations, so one RUN is one line.
func joinContinuations(text string) []string {
	var out []string
	var cur strings.Builder
	for _, l := range strings.Split(text, "\n") {
		if strings.HasSuffix(l, "\\") {
			cur.WriteString(strings.TrimSuffix(l, "\\") + " ")
			continue
		}
		cur.WriteString(l)
		out = append(out, cur.String())
		cur.Reset()
	}
	return out
}

// checkPackageInstalls returns the places where a Containerfile brings a package in by any way but the snapshot installer.
func checkPackageInstalls(text string) []string {
	var bad []string
	for _, l := range joinContinuations(text) {
		trim := strings.TrimSpace(l)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if directInstall.MatchString(trim) || rpmInstall.MatchString(trim) {
			bad = append(bad, "a package is installed outside packaging/rpms/install.sh: "+trim)
		}
		if repoAdders.MatchString(trim) && !strings.HasPrefix(strings.ToUpper(trim), "COPY ") {
			bad = append(bad, "a repository is configured: "+trim)
		}
		if strings.HasPrefix(strings.ToUpper(trim), "COPY ") && strings.Contains(trim, ".repo") {
			bad = append(bad, "a repository file is copied into an image: "+trim)
		}
	}
	return bad
}

func TestTheRepoFileGuardRejectsWhatItMust(t *testing.T) {
	for name, text := range map[string]string{
		"http baseurl":  "[x]\nbaseurl=http://example.com/rpms/\n",
		"https baseurl": "[x]\nbaseurl = https://example.com/$basearch/\n",
		"a mirrorlist":  "[x]\nmirrorlist=https://mirrors.example.com/list\n",
		"a metalink":    "[x]\nmetalink=https://mirrors.example.com/m\n",
		"ftp":           "[x]\nbaseurl=ftp://example.com/x\n",
		"indented":      "[x]\n  BASEURL=HTTPS://example.com/\n",
	} {
		if len(checkRepoFile(text)) == 0 {
			t.Errorf("the repo guard accepts %s", name)
		}
	}
	for name, text := range map[string]string{
		"file url":    "[osbc-snapshot]\nbaseurl=file:///snap/repo\ngpgcheck=1\n",
		"a comment":   "# baseurl=https://example.com\n[x]\n",
		"only a name": "[x]\nname=baseurl is not a url\n",
	} {
		if bad := checkRepoFile(text); len(bad) != 0 {
			t.Errorf("the repo guard rejects %s: %v", name, bad)
		}
	}
}

func TestThePackageInstallGuardRejectsWhatItMust(t *testing.T) {
	for name, text := range map[string]string{
		"dnf install":        "RUN dnf -y install chrony\n",
		"yum install":        "RUN yum install -y x\n",
		"microdnf":           "RUN microdnf install x\n",
		"dnf upgrade":        "RUN dnf -y upgrade\n",
		"rpm -i":             "RUN rpm -ivh /tmp/x.rpm\n",
		"rpm --install":      "RUN rpm --install /tmp/x.rpm\n",
		"in a continuation":  "RUN set -eux; \\\n    dnf -y --setopt=install_weak_deps=False install gcc\n",
		"epel-release":       "RUN something epel-release\n",
		"a repo is added":    "RUN dnf config-manager --set-enabled crb\n",
		"a repo file copied": "COPY kamailio.repo /etc/yum.repos.d/kamailio.repo\n",
	} {
		if len(checkPackageInstalls(text)) == 0 {
			t.Errorf("the install guard accepts %s", name)
		}
	}
	for name, text := range map[string]string{
		"the installer":  "RUN sh /tmp/osbc-rpms/install.sh kamailio\n",
		"a comment":      "# dnf install of anything is not done here\n",
		"rpm -qa":        "RUN rpm -qa | sort > /etc/x\n",
		"rpm -q":         "RUN rpm -q --qf '%{VERSION}' kernel-core\n",
		"dnf clean":      "RUN dnf clean all\n",
		"rpm --eval":     "RUN rpm --eval '%{_arch}'\n",
		"copy of a conf": "COPY chrony.conf /etc/chrony.conf\n",
	} {
		if bad := checkPackageInstalls(text); len(bad) != 0 {
			t.Errorf("the install guard rejects %s: %v", name, bad)
		}
	}
}

// git clone is an input from outside: the RTPEngine source is an image of the owner's Harbor.
func TestTheBuildFileGuardRefusesAGitClone(t *testing.T) {
	for name, text := range map[string]string{
		"git clone":       "RUN git clone https://github.com/sipwise/rtpengine.git /src\n",
		"with options":    "RUN git clone --quiet --branch x https://example.com/r.git\n",
		"in a workflow":   "      - run: git clone https://example.com/r.git\n",
		"git submodule":   "RUN git submodule update --init\n",
		"git ls-remote":   "RUN git ls-remote https://example.com/r.git\n",
		"git archive url": "RUN git archive --remote=ssh://example.com/r.git HEAD\n",
	} {
		if len(checkBuildFile(text, true)) == 0 {
			t.Errorf("the guard accepts %s", name)
		}
	}
	// the workflows fetch the commit under test with git: that is the one place git talks to the server, and it is not a build input
	if bad := checkBuildFile("RUN git archive --format=tar HEAD\n", true); len(bad) != 0 {
		t.Errorf("a local git archive is not a fetch: %v", bad)
	}
}

func repoFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(root, "packaging"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".repo") {
			out = append(out, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Only the snapshot builder (packaging/rpms/upstream, used by packaging/rpms/resolve.sh on the owner's machine) may name an upstream
// repository; no Containerfile may copy or configure one, and no committed repository file reaches the network anywhere else.
func TestNoRepositoryFileReachesTheNetworkOutsideTheSnapshotBuilder(t *testing.T) {
	sanctioned := filepath.Join(root, "packaging", "rpms", "upstream") + string(filepath.Separator)
	n := 0
	for _, f := range repoFiles(t) {
		if strings.HasPrefix(f, sanctioned) {
			n++
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // repository files
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range checkRepoFile(string(b)) {
			t.Errorf("%s reaches the network: %s", f, bad)
		}
	}
	if n < 2 {
		t.Errorf("packaging/rpms/upstream holds %d repository files: the snapshot builder needs the Kamailio and the EPEL one at least", n)
	}
	for _, f := range containerfiles(t) {
		if filepath.Base(filepath.Dir(f)) == "rpms" {
			continue // the snapshot builder itself
		}
		b, _ := os.ReadFile(f) //nolint:gosec // repository files
		for _, msg := range checkPackageInstalls(string(b)) {
			t.Errorf("%s: %s", filepath.Base(filepath.Dir(f))+"/Containerfile", msg)
		}
		if strings.Contains(string(b), "rpms/upstream") {
			t.Errorf("%s uses the upstream repository files of the snapshot builder", f)
		}
	}
}

// ---- the list, the lock and the sets ----

type lockEntry struct{ nvra, sha string }

func parseLock(t *testing.T, rel string) []lockEntry {
	t.Helper()
	var out []lockEntry
	for i, l := range strings.Split(read(t, rel), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 2 || !rpmNVRA.MatchString(f[0]) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(f[1]) {
			t.Fatalf("%s:%d: not \"name-version-release.arch sha256\": %q", rel, i+1, l)
		}
		out = append(out, lockEntry{f[0], f[1]})
	}
	return out
}

// nvraName returns the name of a name-version-release.arch string.
func nvraName(nvra string) string {
	s := strings.TrimSuffix(strings.TrimSuffix(nvra, ".x86_64"), ".noarch")
	for i := 0; i < 2; i++ {
		if j := strings.LastIndex(s, "-"); j > 0 {
			s = s[:j]
		}
	}
	return s
}

func parseList(t *testing.T) map[string][]string {
	t.Helper()
	sets := map[string][]string{}
	for i, l := range strings.Split(read(t, "packaging/rpms.list"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 2 {
			t.Fatalf("packaging/rpms.list:%d: not \"set package\": %q", i+1, l)
		}
		sets[f[0]] = append(sets[f[0]], f[1])
	}
	return sets
}

func TestTheLockIsSortedWellFormedAndHasNoDuplicates(t *testing.T) {
	lock := parseLock(t, "packaging/rpms.lock")
	if len(lock) < 50 {
		t.Fatalf("packaging/rpms.lock has %d RPMs: it holds the whole dependency closure of the lists", len(lock))
	}
	names := make([]string, len(lock))
	seen := map[string]bool{}
	for i, e := range lock {
		names[i] = e.nvra
		if seen[e.nvra] {
			t.Errorf("%s is in the lock twice", e.nvra)
		}
		seen[e.nvra] = true
	}
	if !sort.StringsAreSorted(names) {
		t.Error("packaging/rpms.lock is not sorted: a pull request diff must show exactly what changed")
	}
}

// Every package of the list is in the lock, at the version the list says when it says one: nothing is installed that was not locked.
func TestEveryPackageOfTheListIsLocked(t *testing.T) {
	lock := parseLock(t, "packaging/rpms.lock")
	byName := map[string][]string{}
	for _, e := range lock {
		byName[nvraName(e.nvra)] = append(byName[nvraName(e.nvra)], e.nvra)
	}
	sets := parseList(t)
	if len(sets) < 5 {
		t.Fatalf("packaging/rpms.list has %d sets", len(sets))
	}
	for set, specs := range sets {
		for _, spec := range specs {
			if _, ok := byName[spec]; ok {
				continue
			}
			found := false
			for _, e := range lock {
				if strings.HasPrefix(e.nvra, spec+".") { // name-version-release given
					found = true
				}
			}
			if !found {
				t.Errorf("set %s: %s is in packaging/rpms.list but not in packaging/rpms.lock", set, spec)
			}
		}
	}
}

func TestTheKernelAndItsHeadersAreOneVersion(t *testing.T) {
	var core, devel string
	for _, e := range parseLock(t, "packaging/rpms.lock") {
		switch nvraName(e.nvra) {
		case "kernel-core":
			core = strings.TrimPrefix(e.nvra, "kernel-core-")
		case "kernel-devel":
			devel = strings.TrimPrefix(e.nvra, "kernel-devel-")
		}
	}
	if core == "" || devel != core {
		t.Errorf("kernel-core is %q and kernel-devel %q in the lock: the appliance builds its module for the kernel it installs, so they must be one version", core, devel)
	}
}

// Every set a Containerfile installs is in the list, and every set of the list is installed by some Containerfile.
func TestTheContainerfilesInstallExactlyTheSetsOfTheList(t *testing.T) {
	sets := parseList(t)
	used := map[string]bool{}
	for _, f := range containerfiles(t) {
		b, _ := os.ReadFile(f) //nolint:gosec // repository files
		for _, l := range joinContinuations(string(b)) {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			for _, m := range snapshotSet.FindAllStringSubmatch(l, -1) {
				for _, s := range strings.Split(m[1], ",") {
					used[s] = true
					if _, ok := sets[s]; !ok {
						t.Errorf("%s installs the set %q, which is not in packaging/rpms.list", f, s)
					}
				}
			}
		}
	}
	for s := range sets {
		if !used[s] {
			t.Errorf("the set %q of packaging/rpms.list is installed by no Containerfile", s)
		}
	}
}

// ---- the keys ----

// openpgpFingerprint returns the v4 fingerprint of the first public key in an ASCII-armored block. It is a small reader of the one
// packet it needs (the standard library has no OpenPGP): the test then does not depend on gpg being installed.
func openpgpFingerprint(t *testing.T, armored string) string {
	t.Helper()
	var b64 strings.Builder
	in := false
	for _, l := range strings.Split(armored, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "-----BEGIN PGP PUBLIC KEY BLOCK"):
			in = true
		case strings.HasPrefix(l, "-----END"):
			in = false
		case in && l != "" && !strings.Contains(l, ":") && !strings.HasPrefix(l, "="):
			b64.WriteString(l)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil || len(raw) < 3 {
		t.Fatalf("not an armored public key: %v", err)
	}
	h := raw[0]
	if h&0x80 == 0 {
		t.Fatal("not an OpenPGP packet")
	}
	var tag, hdr, n int
	if h&0x40 != 0 { // new format
		tag = int(h & 0x3f)
		switch l0 := int(raw[1]); {
		case l0 < 192:
			hdr, n = 2, l0
		case l0 < 224:
			hdr, n = 3, (l0-192)<<8+int(raw[2])+192
		default:
			hdr, n = 5, int(raw[2])<<24|int(raw[3])<<16|int(raw[4])<<8|int(raw[5])
		}
	} else {
		tag = int(h>>2) & 0xf
		switch h & 3 {
		case 0:
			hdr, n = 2, int(raw[1])
		case 1:
			hdr, n = 3, int(raw[1])<<8|int(raw[2])
		case 2:
			hdr, n = 5, int(raw[1])<<24|int(raw[2])<<16|int(raw[3])<<8|int(raw[4])
		default:
			t.Fatal("an indeterminate packet length")
		}
	}
	if tag != 6 || hdr+n > len(raw) {
		t.Fatalf("the first packet is not a public key (tag %d)", tag)
	}
	body := raw[hdr : hdr+n]
	if body[0] != 4 {
		t.Fatalf("a version %d key: only v4 is read here", body[0])
	}
	s := sha1.New() //nolint:gosec // see the import
	s.Write([]byte{0x99, byte(len(body) >> 8 & 0xff), byte(len(body) & 0xff)})
	s.Write(body)
	return strings.ToUpper(hex.EncodeToString(s.Sum(nil)))
}

func TestTheKeyReaderGivesTheFingerprintOfAKnownKey(t *testing.T) {
	// the Kamailio key that has been in the repository since the first build: its fingerprint is in the old Containerfile and in KAMAILIO-BUILD.md
	got := openpgpFingerprint(t, read(t, "packaging/rpm-keys/RPM-GPG-KEY-kamailio"))
	if got != "13B55F7C63EA5879DE929C5CBC1DED8A17A12EE1" {
		t.Errorf("fingerprint of the Kamailio key = %s", got)
	}
}

// The vendor keys are committed, and their fingerprints are pinned in a file that install.sh and resolve.sh check at run time.
func TestTheVendorKeysAreCommittedAndPinnedByFingerprint(t *testing.T) {
	pins, sums := map[string]string{}, map[string]string{}
	for _, l := range strings.Split(read(t, "packaging/rpm-keys/FINGERPRINTS"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 3 || !regexp.MustCompile(`^[0-9A-F]{40}$`).MatchString(f[1]) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(f[2]) {
			t.Fatalf("packaging/rpm-keys/FINGERPRINTS: not \"file FINGERPRINT sha256\" (40 upper-case hex, 64 hex): %q", l)
		}
		pins[f[0]] = f[1]
		sums[f[0]] = f[2]
	}
	want := map[string]string{
		"RPM-GPG-KEY-Rocky-9":  "21CB256AE16FC54C6E652949702D426D350D275D",
		"RPM-GPG-KEY-EPEL-9":   "FF8AD1344597106ECE813B918A3872BF3228467C",
		"RPM-GPG-KEY-kamailio": "13B55F7C63EA5879DE929C5CBC1DED8A17A12EE1",
	}
	wantSums := map[string]string{
		"RPM-GPG-KEY-Rocky-9":  "3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1",
		"RPM-GPG-KEY-EPEL-9":   "fcf0eab4f05a1c0de6363ac4b707600a27a9d774e9b491059e59e6921b255a84",
		"RPM-GPG-KEY-kamailio": "10d8cf2db8c192e029c5418136d7db905878856973fc0ed05c23f3459f20865b",
	}
	for file, fpr := range want {
		if pins[file] != fpr {
			t.Errorf("packaging/rpm-keys/FINGERPRINTS pins %s to %q, want %s (the vendor's published fingerprint)", file, pins[file], fpr)
		}
		// the sha256 of each key file is written here too, not only in FINGERPRINTS: a change of a key file (a subkey, a second key) then needs a change
		// of this test, which the owner has to approve (docs/BUILD-INPUTS.md section 7)
		if sum := sha256.Sum256([]byte(read(t, "packaging/rpm-keys/"+file))); hex.EncodeToString(sum[:]) != wantSums[file] || sums[file] != wantSums[file] {
			t.Errorf("packaging/rpm-keys/%s is not the file whose sha256 is pinned in FINGERPRINTS (nothing may be appended to a key file)", file)
		}
		if got := openpgpFingerprint(t, read(t, "packaging/rpm-keys/"+file)); got != fpr {
			t.Errorf("packaging/rpm-keys/%s has the fingerprint %s, not the pinned %s", file, got, fpr)
		}
	}
	if len(pins) != len(want) {
		t.Errorf("FINGERPRINTS pins %d keys, want %d: a key that is not pinned is not trusted", len(pins), len(want))
	}
	for _, f := range []string{"packaging/rpms/resolve.sh", "packaging/rpms/install.sh"} {
		s := read(t, f)
		if !strings.Contains(s, "FINGERPRINTS") || !strings.Contains(s, "gpgcheck=1") && f == "packaging/rpms/install.sh" {
			t.Errorf("%s does not check the keys against packaging/rpm-keys/FINGERPRINTS (and install with gpgcheck=1)", f)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "packaging", "kamailio", "RPM-GPG-KEY-kamailio")); err == nil {
		t.Error("packaging/kamailio/RPM-GPG-KEY-kamailio is still there: the key lives in packaging/rpm-keys only")
	}
}

// ---- the pins ----

type pin struct{ image, digest, lock string }

func readPin(t *testing.T, rel, lockKey string) pin {
	t.Helper()
	kv := keyValues(t, rel)
	return pin{kv["image"], kv["digest"], kv[lockKey]}
}

func checkPinValue(t *testing.T, rel string, p pin) string {
	t.Helper()
	if !strings.HasPrefix(p.image, harborHost) {
		t.Errorf("%s: image %q is not in the Harbor project osbc-build", rel, p.image)
	}
	switch {
	case digestValue.MatchString(p.digest):
		return p.digest
	case p.digest == "PENDING":
		if digestsRequired() {
			t.Errorf("%s: digest=PENDING: the owner has to build and push the image and write its digest here before a release or a merge (docs/BUILD-INPUTS.md)", rel)
		}
		return pendingDigest
	}
	t.Errorf("%s: digest %q is neither a sha256 digest nor PENDING", rel, p.digest)
	return ""
}

func TestTheSnapshotImageIsPinnedAndMatchesTheLock(t *testing.T) {
	p := readPin(t, "packaging/rpms.digest", "rpms_lock")
	if want := hex12(read(t, "packaging/rpms.lock")); p.lock != want {
		t.Errorf("packaging/rpms.digest says the lock is %s but it is %s: build and push the snapshot image of the new lock (docs/BUILD-INPUTS.md) and update the file", p.lock, want)
	}
	d := checkPinValue(t, "packaging/rpms.digest", p)
	ref := p.image + "@" + d
	for _, f := range []string{"packaging/kamailio/Containerfile", "packaging/rtpengine/Containerfile", "packaging/sbc/Containerfile", "packaging/appliance/Containerfile"} {
		if !strings.Contains(read(t, f), "\nARG RPMS_IMAGE="+ref+"\n") {
			t.Errorf("%s does not default RPMS_IMAGE to %s (the image and digest of packaging/rpms.digest)", f, ref)
		}
	}
	if !regexp.MustCompile(`(?m)^RPMS_IMAGE := ` + regexp.QuoteMeta(ref) + `$`).MatchString(read(t, "Makefile")) {
		t.Errorf("the Makefile does not set RPMS_IMAGE := %s", ref)
	}
}

type srcLock struct{ tag, commit, tree string }

func readSrcLock(t *testing.T) srcLock {
	kv := keyValues(t, "packaging/rtpengine-src.lock")
	return srcLock{kv["tag"], kv["commit"], kv["tree_sha256"]}
}

func TestTheRTPEngineSourceImageIsPinnedAndMatchesItsLock(t *testing.T) {
	l := readSrcLock(t)
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(l.commit) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(l.tree) || !strings.HasPrefix(l.tag, "mr") {
		t.Fatalf("packaging/rtpengine-src.lock is incomplete: %+v", l)
	}
	p := readPin(t, "packaging/rtpengine-src.digest", "src_lock")
	if want := hex12(read(t, "packaging/rtpengine-src.lock")); p.lock != want {
		t.Errorf("packaging/rtpengine-src.digest says the lock is %s but it is %s: build and push the source image and update the file", p.lock, want)
	}
	d := checkPinValue(t, "packaging/rtpengine-src.digest", p)
	cf := read(t, "packaging/rtpengine/Containerfile")
	if !strings.Contains(cf, "\nARG RTPENGINE_SRC_IMAGE="+p.image+"@"+d+"\n") {
		t.Error("packaging/rtpengine/Containerfile does not default RTPENGINE_SRC_IMAGE to the image and digest of packaging/rtpengine-src.digest")
	}
	// the tag and the commit the Containerfile builds are the ones locked, and the version the Makefile and the SBC image use is the tag's
	for _, must := range []string{"\nARG RTPENGINE_TAG=" + l.tag + "\n", "\nARG RTPENGINE_COMMIT=" + l.commit + "\n"} {
		if !strings.Contains(cf, must) {
			t.Errorf("packaging/rtpengine/Containerfile lacks %q: it must build the tag and commit of packaging/rtpengine-src.lock", strings.TrimSpace(must))
		}
	}
	if !strings.Contains(read(t, "Makefile"), "\nRTPENGINE_VERSION := "+strings.TrimPrefix(l.tag, "mr")+"\n") {
		t.Error("the Makefile's RTPENGINE_VERSION is not the version of packaging/rtpengine-src.lock")
	}
	if !regexp.MustCompile(`(?m)^RTPENGINE_SRC_IMAGE := ` + regexp.QuoteMeta(p.image+"@"+d) + `$`).MatchString(read(t, "Makefile")) {
		t.Error("the Makefile does not set RTPENGINE_SRC_IMAGE to the image and digest of packaging/rtpengine-src.digest")
	}
}

func TestTheRTPEngineContainerfileBuildsFromThePinnedSourceImage(t *testing.T) {
	cf := read(t, "packaging/rtpengine/Containerfile")
	for _, must := range []string{"FROM ${RTPENGINE_SRC_IMAGE} AS src", "from=src", "rpms/install.sh rtpengine-build", "cat /src/COMMIT"} {
		if !strings.Contains(cf, must) {
			t.Errorf("packaging/rtpengine/Containerfile lacks %q", must)
		}
	}
	if strings.Contains(cf, "git ") {
		t.Error("packaging/rtpengine/Containerfile runs git: the source is the pinned image")
	}
}

// Every Containerfile that installs from the snapshot gets it by its pinned image, from a mount (the repository is not copied into a layer),
// and builds with no network when the Makefile asks.
func TestTheContainerfilesInstallFromTheMountedSnapshot(t *testing.T) {
	for _, f := range []string{"packaging/kamailio/Containerfile", "packaging/rtpengine/Containerfile", "packaging/sbc/Containerfile", "packaging/appliance/Containerfile", "packaging/iso/Containerfile"} {
		cf := read(t, f)
		for _, must := range []string{"\nFROM ${RPMS_IMAGE} AS rpms\n", "--mount=type=bind,from=rpms,target=/snap", "rpms/install.sh"} {
			if !strings.Contains(cf, must) {
				t.Errorf("%s lacks %q", f, must)
			}
		}
	}
}

func TestTheMakefileBuildsWithoutANetworkAndPublicBuildsHaveTheirOwnSnapshot(t *testing.T) {
	mk := read(t, "Makefile")
	for _, must := range []string{"NETWORK_ARG", "--network=none", "osbc-rpms-public", "RPMS_STRICT=0", "rpms-public-image", "rpms-check"} {
		if !strings.Contains(mk, must) {
			t.Errorf("the Makefile lacks %q", must)
		}
	}
	// the strict (harbor) build has no network; the public one is documented as not strict
	if !regexp.MustCompile(`(?m)^ifeq \(\$\(BUILD_INPUTS\),harbor\)\n[^\n]*\n(?:[^\n]*\n)*?NETWORK_ARG := --network=none$`).MatchString(strings.ReplaceAll(mk, "else ifeq", "ifeq")) {
		t.Error("the Makefile does not build with --network=none in the harbor (strict) mode")
	}
}

func TestTheGiteaCIFetchesTheSnapshotAndTheSourceByDigest(t *testing.T) {
	ci := read(t, ".gitea/workflows/ci.yml")
	// the job "go" is the required check: it stays red while a digest is PENDING
	goJob := ci[strings.Index(ci, "\n  go:\n"):strings.Index(ci, "\n  vulncheck:\n")]
	if !strings.Contains(goJob, `OSBC_REQUIRE_DIGESTS: "1"`) {
		t.Error("the job go of .gitea/workflows/ci.yml does not set OSBC_REQUIRE_DIGESTS=1: a PENDING digest could be merged")
	}
	if bs, _ := os.ReadFile(filepath.Join(root, "scripts", "build-input-images.sh")); !strings.Contains(string(bs), "docker build --no-cache --pull") {
		t.Error("scripts/build-input-images.sh refreshes the snapshot with a cached or unpulled build")
	}
	if !strings.Contains(read(t, "packaging/rtpengine/Containerfile"), "tree_sha256") {
		t.Error("the RTPEngine source stage does not check the tree hash of packaging/rtpengine-src.lock")
	}
	if strings.Contains(read(t, "packaging/rpms/verify.sh"), `[ -z "" ]`) {
		t.Error("dead check in verify.sh")
	}
	for _, must := range []string{"sh scripts/ci-fetch-inputs.sh rpms", "sh scripts/ci-fetch-inputs.sh rtpengine-src", "sh scripts/ci-fetch-inputs.sh ffmpeg-src", "\n  inputs:\n"} {
		if !strings.Contains(ci, must) {
			t.Errorf(".gitea/workflows/ci.yml lacks %q", must)
		}
	}
}

// ---- the scripts ----

func runScript(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "sh", args...) //nolint:gosec // our own scripts
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func TestCIStopsClearlyWhenTheSnapshotDigestIsMissingOrStale(t *testing.T) {
	for _, kind := range []struct{ name, file, lockKey, lockFile, image string }{
		{"rpms", "rpms.digest", "rpms_lock", "rpms.lock", "osbc-rpms"},
		{"rtpengine-src", "rtpengine-src.digest", "src_lock", "rtpengine-src.lock", "osbc-rtpengine-src"},
		{"ffmpeg-src", "ffmpeg-src.digest", "src_lock", "ffmpeg-src.lock", "osbc-ffmpeg-src"},
		{"kamailio-src", "kamailio-src.digest", "src_lock", "kamailio-src.lock", "osbc-kamailio-src"},
	} {
		dir := t.TempDir()
		write := func(name, body string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(kind.lockFile, "x\n")
		pinFile := func(lock, digest string) string {
			return kind.lockKey + "=" + lock + "\nimage=harbor.tftsr.com/osbc-build/" + kind.image + "\ndigest=" + digest + "\n"
		}
		env := []string{"OSBC_PACKAGING=" + dir, "HARBOR_PULL_USER=u", "HARBOR_PULL_PASSWORD=p"}
		script, _ := filepath.Abs(filepath.Join(root, "scripts", "ci-fetch-inputs.sh"))

		write(kind.file, pinFile(hex12("x\n"), "PENDING"))
		out, err := runScript(t, root, env, script, kind.name)
		if err == nil || !strings.Contains(out, "PENDING") || !strings.Contains(out, "docs/BUILD-INPUTS.md") {
			t.Errorf("%s with a PENDING digest: want a stop that says PENDING and where the commands are, got %v: %s", kind.name, err, out)
		}
		write(kind.file, pinFile("000000000000", "sha256:"+strings.Repeat("a", 64)))
		out, err = runScript(t, root, env, script, kind.name)
		if err == nil || !strings.Contains(out, kind.lockFile) {
			t.Errorf("%s with a digest of another lock was accepted: %v %s", kind.name, err, out)
		}
	}
}

// installSandbox makes a folder laid out like what install.sh sees in a build (the repository's lists and keys as RPMS_CTX, the snapshot
// as RPMS_MNT) with stand-ins for gpg, rpm and dnf on the PATH that record what they are asked to do.
func installSandbox(t *testing.T) (dir string, env []string) {
	t.Helper()
	dir = t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"ctx/rpm-keys", "snap/repo", "bin", "etc/yum.repos.d"} {
		must(os.MkdirAll(filepath.Join(dir, d), 0o750))
	}
	put := func(rel, body string, mode os.FileMode) {
		must(os.WriteFile(filepath.Join(dir, rel), []byte(body), mode))
	} //nolint:gosec // test files
	put("ctx/rpms.list", "kamailio kamailio-6.1.5-0.el9.rocky\nsbc chrony\n", 0o600)
	lock := "chrony-4.8-1.el9.x86_64 " + strings.Repeat("a", 64) + "\nkamailio-6.1.5-0.el9.rocky.x86_64 " + strings.Repeat("b", 64) + "\n"
	put("ctx/rpms.lock", lock, 0o600)
	put("snap/rpms.lock", lock, 0o600)
	put("ctx/rpm-keys/FINGERPRINTS", "K1 "+strings.Repeat("A", 40)+" a7998f247bd965694ff227fa325c81169a07471a8b6808d3e002a486c4e65975\n", 0o600)
	put("ctx/rpm-keys/K1", "key\n", 0o600)
	// gpg answers with the fingerprint the test sets; rpm and dnf only record
	put("bin/gpg", "#!/bin/sh\necho 'pub:-:4096:1:AAAAAAAAAAAAAAAA:1:::-:::scESC:::::::'\necho \"fpr:::::::::${TEST_FPR:-"+strings.Repeat("A", 40)+"}:\"\n", 0o755)
	put("bin/rpm", "#!/bin/sh\necho \"rpm $*\" >> \"$TEST_LOG\"\ncase \"$1\" in -qa) if grep -q '^dnf .* install ' \"$TEST_LOG\"; then cat \"$TEST_INSTALLED\"; else cat \"$TEST_BEFORE\"; fi ;; esac\n", 0o755)
	put("bin/dnf", "#!/bin/sh\necho \"dnf $*\" >> \"$TEST_LOG\"\n", 0o755)
	put("installed.txt", "base-1-1.el9.x86_64\nchrony-4.8-1.el9.x86_64\n", 0o600)
	put("before.txt", "base-1-1.el9.x86_64\n", 0o600)
	env = []string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "RPMS_CTX=" + filepath.Join(dir, "ctx"), "RPMS_MNT=" + filepath.Join(dir, "snap"),
		"RPMS_REPO_DIR=" + filepath.Join(dir, "etc/yum.repos.d"), "TEST_LOG=" + filepath.Join(dir, "log"), "TEST_INSTALLED=" + filepath.Join(dir, "installed.txt"), "TEST_BEFORE=" + filepath.Join(dir, "before.txt"), "RPMS_STRICT=1"}
	return dir, env
}

func TestTheInstallerRefusesWhatItMust(t *testing.T) {
	script, _ := filepath.Abs(filepath.Join(root, "packaging", "rpms", "install.sh"))
	for name, c := range map[string]struct {
		args   []string
		extra  []string
		mutate func(dir string)
		want   string
	}{
		"an unknown set":      {args: []string{"nosuchset"}, want: "nosuchset"},
		"no set at all":       {args: nil, want: "usage"},
		"another fingerprint": {args: []string{"kamailio"}, extra: []string{"TEST_FPR=" + strings.Repeat("B", 40)}, want: "fingerprint"},
		"a snapshot of another lock": {args: []string{"kamailio"}, mutate: func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, "snap/rpms.lock"), []byte("x-1-1.x86_64 "+strings.Repeat("c", 64)+"\n"), 0o600)
		}, want: "rpms.lock"},
		"a key file with something appended": {args: []string{"kamailio"}, mutate: func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, "ctx/rpm-keys/K1"), []byte("key\nanother key\n"), 0o600)
		}, want: "not the pinned file"},
		"a strict flag that is not 0 or 1": {args: []string{"kamailio"}, extra: []string{"RPMS_STRICT=true"}, want: "RPMS_STRICT"},
		"a key that is not pinned": {args: []string{"kamailio"}, mutate: func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, "ctx/rpm-keys/UNPINNED"), []byte("key\n"), 0o600)
		}, want: "UNPINNED"},
		"a package that is not in the lock after the install": {args: []string{"kamailio"}, mutate: func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, "installed.txt"), []byte("base-1-1.el9.x86_64\nchrony-4.8-1.el9.x86_64\nevil-1-1.el9.x86_64\n"), 0o600)
		}, want: "evil-1-1.el9.x86_64"},
	} {
		dir, env := installSandbox(t)
		if c.mutate != nil {
			c.mutate(dir)
		}
		out, err := runScript(t, dir, append(env, c.extra...), append([]string{script}, c.args...)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: want a failure that says %q, got %v: %s", name, c.want, err, out)
		}
	}
}

func TestTheInstallerInstallsOnlyFromTheSnapshotRepository(t *testing.T) {
	script, _ := filepath.Abs(filepath.Join(root, "packaging", "rpms", "install.sh"))
	dir, env := installSandbox(t)
	if out, err := runScript(t, dir, env, script, "kamailio"); err != nil {
		t.Fatalf("install.sh kamailio: %v: %s", err, out)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "log")) //nolint:gosec // test file
	var install string
	for _, l := range strings.Split(string(log), "\n") {
		if strings.HasPrefix(l, "dnf ") && strings.Contains(l, " install ") {
			install = l
		}
	}
	for _, want := range []string{"--disablerepo=*", "--enablerepo=osbc-snapshot", "install_weak_deps=False", " kamailio-6.1.5-0.el9.rocky"} {
		if !strings.Contains(install, want) {
			t.Errorf("the dnf command lacks %q: %q", want, install)
		}
	}
	if strings.Contains(install, "chrony") {
		t.Errorf("the set kamailio installed a package of another set: %q", install)
	}
	// the repository file gpgchecks, with the pinned key, and is gone afterwards
	if ents, _ := os.ReadDir(filepath.Join(dir, "etc/yum.repos.d")); len(ents) != 0 {
		t.Errorf("the snapshot repository file was left in the image: %v", ents)
	}
}
