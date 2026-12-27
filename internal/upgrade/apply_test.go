// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// host is a fake host that keeps what dnf and rpm would: the installed versions, changed by a transaction from a repository.
type host struct {
	t                             *testing.T
	log                           []string
	stage                         string
	iso                           *rig
	free                          uint64
	mounts                        string
	fail                          map[string]error // a step (the first words of a command, or the name of a hook) that fails
	healthy                       []bool           // the answers of the health check, in order
	audits                        []string
	resumed                       int
	restored                      int
	locked                        int
	installed                     map[string]string
	skip                          string // a package that a transaction leaves alone (an exclude in dnf.conf)
	rescue, damaged, stillDamaged bool
	reinstalled                   []string
	needs                         []string   // packages the relay on the medium requires
	checked                       [][]string // the packages each look for damaged files was about
	emptyLibs                     bool       // files of a library are empty until it is installed again
	asked                         []Services
	crashAt                       string // a command at which the host loses power
	frozen                        bool
}

type crash struct{}

// lostWrites is a host that lost its power while the packages were written: their files are there and empty, the tool and its recovery among them.
func lostWrites(t *testing.T) *host {
	t.Helper()
	h := newHost(t)
	if !h.applyCrashing("dnf upgrade") {
		t.Fatal("no crash")
	}
	if !h.rescue {
		t.Fatal("nothing outside of the packages is there to repair them")
	}
	h.damaged, h.log = true, nil
	return h
}

func (h *host) note(s string) {
	h.log = append(h.log, s)
	if !h.frozen && (s == "quiesce" || s == "save-config" || s == "restore-config" || strings.Contains(s, "dnf")) {
		h.t.Errorf("%q with the configuration not frozen", s)
	}
}

// repoVersions is what the rpm files of a repository folder hold: name -> version-release.
func repoVersions(t *testing.T, repo string) map[string]string {
	t.Helper()
	out := map[string]string{}
	ents, err := os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if n, v, ok := parseRPMName(e.Name()); ok {
			out[n] = v
		}
	}
	return out
}

// release is every package an upgrade moves, at the versions given.
func release(osbc, kamailio, relay string) map[string]string {
	return map[string]string{"osbc": osbc, "kamailio": kamailio, "kamailio-tls": kamailio, "kamailio-http_client": kamailio, "ngcp-rtpengine": relay, "ngcp-rtpengine-kmod-src": relay}
}

// carry makes the packages the whole content of the medium, and signs it.
func (r *rig) carry(t *testing.T, versions map[string]string) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(r.root, "repo")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.root, "repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	r.m.Files = nil
	for _, n := range names(versions) {
		body, p := []byte("package "+n), "repo/"+n+"-"+versions[n]+".x86_64.rpm"
		if err := os.WriteFile(filepath.Join(r.root, p), body, 0o644); err != nil { //nolint:gosec // a test tree
			t.Fatal(err)
		}
		r.m.Files = append(r.m.Files, File{Path: p, SHA256: sum(body), Size: int64(len(body))})
	}
	r.write(t)
}

func newHost(t *testing.T) *host {
	t.Helper()
	old := KeyOwner
	t.Cleanup(func() { KeyOwner = old })
	KeyOwner = uid()
	h := &host{t: t, stage: filepath.Join(t.TempDir(), "state"), fail: map[string]error{}, free: 1 << 40, healthy: []bool{true},
		installed: release("2.0.0-1", "6.1.4-1", "26.3.1.4-1")}
	if err := os.Mkdir(h.stage, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // whatever happened to the upgrade: frozen while it did not end, and only then
		_, err := os.Lstat(filepath.Join(h.stage, journalFile))
		if touched := slices.Contains(h.log, "quiesce"); touched && h.frozen != (err == nil) {
			t.Errorf("frozen %v, and the journal of an unfinished upgrade: %v", h.frozen, err)
		}
	})
	h.iso = newRig(t)
	h.iso.carry(t, release("2.1.0-1", "6.1.5-1", "26.3.1.5-1"))
	h.mounts = "36 1 7:0 / " + h.iso.root + " ro,nodev,nosuid,noexec,relatime - iso9660 /dev/loop0 ro\n"
	// the release that runs now: kept as the real run keeps it, a staged copy of its own signed medium
	old2 := &rig{root: t.TempDir(), pub: h.iso.pub, priv: h.iso.priv}
	old2.m = Manifest{Format: 1, Product: "osbc", Version: "2.0.0", MinFrom: "1.0.0", Arch: "x86_64", Released: "2026-06-01"}
	old2.carry(t, release("2.0.0-1", "6.1.4-1", "26.3.1.4-1"))
	if _, err := Stage(old2.root, []ed25519.PublicKey{h.iso.pub}, filepath.Join(h.stage, "previous")); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *host) env() Env {
	return Env{
		StageRoot: h.stage,
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			c = strings.TrimPrefix(c, "env SYSTEMD_OFFLINE=1 ") // dnf is run so that its scriptlets restart nothing
			h.note(c)
			if h.crashAt != "" && strings.HasPrefix(c, h.crashAt) {
				panic(crash{})
			}
			for k, err := range h.fail {
				if strings.HasPrefix(c, k) {
					return nil, err
				}
			}
			switch name {
			case "rpm": // as the package manager: -q fails for a name that is not installed, -qa lists those that are
				asked := args[3:]
				var sb strings.Builder
				var err error
				for _, n := range asked {
					if v, ok := h.installed[n]; ok {
						sb.WriteString(n + " " + v + "\n")
					} else if args[0] == "-q" {
						fmt.Fprintf(&sb, "package %s is not installed\n", n)
						err = errors.New("exit status 1")
					}
				}
				return []byte(sb.String()), err
			case "env":
				verb := args[2]
				var repo string
				var named []string
				for _, a := range args[3:] {
					if strings.HasPrefix(a, "--repofrompath=osbc-upgrade,") {
						repo = strings.TrimPrefix(a, "--repofrompath=osbc-upgrade,")
					} else if !strings.HasPrefix(a, "-") {
						named = append(named, a)
					}
				}
				if verb == "downgrade" {
					return nil, errors.New("no packages marked for downgrade") // what dnf says when nothing is lower
				}
				have := repoVersions(h.t, repo)
				for _, n := range named { // only what is named moves; upgrade leaves a named package that is not installed alone
					v, ok := have[n]
					// upgrade never lowers (the versions of these tests sort as text); distro-sync goes either way
					if !ok || n == h.skip || verb == "upgrade" && (h.installed[n] == "" || v < h.installed[n]) {
						continue
					}
					h.installed[n] = v
				}
				for _, n := range h.needs { // what the new relay requires comes with it, from the same repository or not at all
					if h.installed[n] != "" || n == h.skip {
						continue
					}
					if have[n] == "" {
						return nil, errors.New("nothing provides " + n)
					}
					h.installed[n] = have[n]
				}
			}
			return nil, nil
		},
		Mountinfo: func() ([]byte, error) { return []byte(h.mounts), nil },
		Resolve:   func(p string) (string, error) { return p, nil },
		Free:      func(string) (uint64, error) { return h.free, nil },
		Lock:      func() (func(), error) { h.locked++; return func() { h.locked-- }, nil },
		Frozen:    func() bool { return h.frozen },
		Freeze:    func(on bool) error { h.frozen = on; return h.fail["freeze"] },
		Quiesce:   func() error { h.note("quiesce"); return h.fail["quiesce"] },
		Drain:     func() error { h.note("drain"); return h.fail["drain"] },
		Resume:    func() error { h.note("resume"); h.resumed++; return h.fail["resume"] },
		SaveConfig: func() error {
			h.note("save-config")
			return h.fail["save-config"]
		},
		RestoreConfig: func() error { h.note("restore-config"); h.restored++; return h.fail["restore-config"] },
		Check:         func() error { h.note("check"); return h.fail["check"] },
		Settle:        func() error { h.note("settle"); return h.fail["settle"] },
		Sync:          func() { h.note("sync") },
		Rescue: func(on bool) error {
			h.note(fmt.Sprintf("rescue %v", on))
			if on {
				if err := h.fail["rescue"]; err != nil {
					return err
				}
			}
			h.rescue = on
			return nil
		},
		Damaged: func(packages []string) (bool, error) {
			h.checked = append(h.checked, slices.Clone(packages))
			empty := h.emptyLibs && slices.Contains(packages, "spandsp")
			return h.damaged || empty, h.fail["damaged"]
		},
		Reinstall: func(rpms []string) error {
			h.note("reinstall")
			if !h.stillDamaged {
				h.emptyLibs = false
			}
			h.reinstalled = rpms
			h.damaged = h.stillDamaged
			return h.fail["reinstall"]
		},
		Running: func() (Services, error) {
			h.note("running")
			return Services{Units: []string{"osbc-api.service", "osbc-firewall.service"}, Helpers: []string{"osbc-lost.service"}}, h.fail["running"]
		},
		Restart: func(was Services) error {
			h.note("restart")
			h.asked = append(h.asked, was)
			return h.fail["restart"]
		},
		Health: func() error {
			h.note("health")
			if h.crashAt == "health" {
				panic(crash{})
			}
			ok := true
			if len(h.healthy) > 0 {
				ok, h.healthy = h.healthy[0], h.healthy[1:]
			}
			if !ok {
				return errors.New("the self-test call failed")
			}
			return nil
		},
		Audit: func(event string, kv ...string) { h.audits = append(h.audits, event+" "+strings.Join(kv, " ")) },
	}
}

func (h *host) keys() []ed25519.PublicKey { return []ed25519.PublicKey{h.iso.pub} }

func (h *host) apply() error {
	return Apply(h.iso.root, h.keys(), "2.0.0", "x86_64", h.env())
}

// applyCrashing runs Apply until the host loses power (the command named by crashAt), and says whether it did.
func (h *host) applyCrashing(at string) (crashed bool) {
	h.crashAt = at
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			crashed = true
		}
		h.crashAt = ""
	}()
	_ = h.apply()
	return false
}

func (h *host) idx(prefix string) int {
	for i, c := range h.log {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func (h *host) auditHas(s string) bool {
	return strings.Contains(strings.Join(h.audits, "\n"), s)
}

func (h *host) previousVersion() string {
	m, err := openPrevious(h.stage, h.keys())
	if err != nil {
		return "ERR " + err.Error()
	}
	return m.Version
}

func TestAnUpgradeGoesInOrderAndKeepsThePreviousRelease(t *testing.T) {
	h := newHost(t)
	if err := h.apply(); err != nil {
		t.Fatalf("%v\n%v", err, h.log)
	}
	order := []string{"rpm -q", "quiesce", "drain", "save-config", "dnf upgrade", "rpm -q", "check", "restart", "health", "resume"}
	last := -1
	for _, p := range order {
		i := -1
		for j := last + 1; j < len(h.log); j++ {
			if strings.HasPrefix(h.log[j], p) {
				i = j
				break
			}
		}
		if i < 0 {
			t.Fatalf("%q is not in its place after %d: %v", p, last, h.log)
		}
		last = i
	}
	dnf := h.log[h.idx("dnf upgrade")]
	for _, want := range []string{"-y", "--disablerepo=*", "--repofrompath=osbc-upgrade,", "--enablerepo=osbc-upgrade", "--disableexcludes=all", "--noplugins", "--refresh", "osbc", "kamailio"} {
		if !strings.Contains(dnf, want) {
			t.Errorf("dnf lacks %q: %s", want, dnf)
		}
	}
	for _, c := range h.log {
		if strings.Contains(c, h.iso.root) {
			t.Errorf("the medium itself was given to a command: %s", c)
		}
		if strings.Contains(c, "sh -c") || strings.Contains(c, ";") {
			t.Errorf("a shell: %s", c)
		}
	}
	if h.installed["osbc"] != "2.1.0-1" || h.installed["kamailio"] != "6.1.5-1" {
		t.Errorf("installed %v", h.installed)
	}
	if v := h.previousVersion(); v != "2.1.0" {
		t.Errorf("previous is %s", v)
	}
	ents, _ := os.ReadDir(h.stage)
	for _, e := range ents {
		if e.Name() != "previous" {
			t.Errorf("%s was left in the state folder", e.Name())
		}
	}
	if h.locked != 0 {
		t.Error("the lock was kept")
	}
	for _, ev := range []string{"upgrade-start", "upgrade-installed-after", "upgrade-done"} {
		if !h.auditHas(ev) {
			t.Errorf("no %s in %v", ev, h.audits)
		}
	}
	if !h.auditHas("2.1.0") || !h.auditHas("osbc 2.1.0-1") {
		t.Errorf("audit: %v", h.audits)
	}
}

func TestAMediumThatIsNotMountedSafelyIsRefusedAndNothingChanges(t *testing.T) {
	for name, mounts := range map[string]string{
		"writable":                  "36 1 7:0 / ISO rw,nodev,nosuid,noexec - iso9660 /dev/loop0 rw\n",
		"no nodev":                  "36 1 7:0 / ISO ro,nosuid,noexec - iso9660 /dev/loop0 ro\n",
		"no nosuid":                 "36 1 7:0 / ISO ro,nodev,noexec - iso9660 /dev/loop0 ro\n",
		"no noexec":                 "36 1 7:0 / ISO ro,nodev,nosuid - iso9660 /dev/loop0 ro\n",
		"not a mount":               "36 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
		"a folder of another mount": "36 1 8:1 / /mnt rw,nodev,nosuid,noexec - ext4 /dev/sda1 rw\n",
		"a bind of a writable fs":   "36 1 8:1 /x ISO ro,nodev,nosuid,noexec - ext4 /dev/sda1 rw\n",
		"nothing":                   "",
	} {
		h := newHost(t)
		h.mounts = strings.ReplaceAll(mounts, "ISO", h.iso.root)
		if err := h.apply(); err == nil {
			t.Errorf("%s: taken", name)
		}
		if len(h.log) != 0 {
			t.Errorf("%s: something ran: %v", name, h.log)
		}
		if !h.auditHas("upgrade-refused reason=mount") {
			t.Errorf("%s: the refusal is not on record: %v", name, h.audits)
		}
	}
	h := newHost(t) // a mount point written with escapes (a space) is read
	h.mounts = "36 1 7:0 / " + strings.ReplaceAll(h.iso.root, " ", `\040`) + " ro,nodev,nosuid,noexec - iso9660 /dev/loop0 ro\n"
	if err := h.apply(); err != nil {
		t.Errorf("a good mount: %v", err)
	}
}

func TestEveryRefusalIsOnRecordWithAReasonAndNoMessageText(t *testing.T) {
	tamper := func(h *host) {
		if err := os.WriteFile(filepath.Join(h.iso.root, "repo/osbc-2.1.0-1.x86_64.rpm"), []byte("changed"), 0o644); err != nil { //nolint:gosec // a test tree
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		prep   func(h *host)
		host   string
		reason string // the event and the reason: a refusal, or a stop of an upgrade that had begun
	}{
		"a tampered package":   {tamper, "2.0.0", "medium"},
		"another key":          {func(h *host) { h.iso.pub, _, _ = ed25519.GenerateKey(rand.Reader) }, "2.0.0", "medium"},
		"a downgrade":          {func(h *host) {}, "2.2.0", "version"},
		"a full disk":          {func(h *host) { h.free = 10 }, "2.0.0", "space"},
		"no way back":          {func(h *host) { _ = os.RemoveAll(filepath.Join(h.stage, "previous")) }, "2.0.0", "previous"},
		"a running lock":       {func(h *host) {}, "2.0.0", "lock"},
		"a freeze refused":     {func(h *host) { h.fail["freeze"] = errors.New("no room at /secret/path") }, "2.0.0", "freeze"},
		"a quiesce refused":    {func(h *host) { h.fail["quiesce"] = errors.New("the active node of a pair at /secret/path") }, "2.0.0", "quiesce"},
		"a configuration lost": {func(h *host) { h.fail["save-config"] = errors.New("disk") }, "2.0.0", "config"},
	} {
		h := newHost(t)
		c.prep(h)
		env := h.env()
		if name == "a running lock" {
			env.Lock = func() (func(), error) { return nil, errors.New("another upgrade is running") }
		}
		keys := []ed25519.PublicKey{h.iso.pub}
		if name == "another key" {
			keys = []ed25519.PublicKey{h.iso.pub}
		}
		if err := Apply(h.iso.root, keys, c.host, "x86_64", env); err == nil {
			t.Errorf("%s: taken", name)
			continue
		}
		event := "upgrade-refused"
		if c.reason == "config" {
			event = "upgrade-stopped" // the node was quiesced: it is the stop of an upgrade that began
		}
		if !h.auditHas(event + " reason=" + c.reason) {
			t.Errorf("%s: %v", name, h.audits)
		}
		if h.auditHas("/secret/path") || h.auditHas(h.stage) {
			t.Errorf("%s: a path reached the audit: %v", name, h.audits)
		}
	}
}

// A test medium can carry the keys of development: a host that runs a release takes it only when a person said so.
func TestATestMediumIsRefusedUnlessItIsAskedFor(t *testing.T) {
	h := newHost(t)
	h.iso.m.Test = true
	h.iso.write(t)
	if err := h.apply(); !errors.Is(err, ErrTestMedium) || !h.auditHas("upgrade-refused reason=test") || !h.auditHas("medium=test") || slices.Contains(h.log, "quiesce") {
		t.Fatalf("%v %v %v", err, h.audits, h.log)
	}
	h = newHost(t)
	h.iso.m.Test = true
	h.iso.carry(t, release("2.1.0-0.test", "6.1.5-1", "26.3.1.5-1"))
	env := h.env()
	env.TakeTest = true
	if err := Apply(h.iso.root, []ed25519.PublicKey{h.iso.pub}, "2.0.0", "x86_64", env); err != nil || !h.auditHas("medium=test") {
		t.Fatalf("%v %v", err, h.audits)
	}
}

func TestAnUpgradeThatCannotBeRolledBackOrDoesNotFitIsRefusedFirst(t *testing.T) {
	h := newHost(t)
	if err := os.WriteFile(filepath.Join(h.stage, "previous/repo/osbc-2.0.0-1.x86_64.rpm"), []byte("tampered"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := h.apply(); err == nil || h.idx("quiesce") >= 0 {
		t.Errorf("a tampered previous release was taken: %v", err)
	}
	h = newHost(t)                                   // a state folder others can write to
	if err := os.Chmod(h.stage, 0o777); err != nil { //nolint:gosec // the test makes it writable
		t.Fatal(err)
	}
	if err := h.apply(); err == nil || len(h.log) != 0 {
		t.Errorf("a writable state folder was taken: %v", err)
	}
	h = newHost(t) // a parent that others can write to
	parent := filepath.Dir(h.stage)
	if err := os.Chmod(parent, 0o777); err != nil { //nolint:gosec // the test makes it writable
		t.Fatal(err)
	}
	if err := h.apply(); err == nil || len(h.log) != 0 {
		t.Errorf("a state folder under a writable folder was taken: %v", err)
	}
	_ = os.Chmod(parent, 0o700) //nolint:gosec // the test makes the folder writable
}

func TestThePreviousReleaseMustBeTheOneThatRuns(t *testing.T) {
	h := newHost(t) // the host runs 2.0.0 but a different osbc is installed: the kept copy is not the way back
	h.installed["osbc"] = "2.0.1-1"
	if err := h.apply(); err == nil || h.idx("quiesce") >= 0 || h.idx("dnf") >= 0 {
		t.Errorf("a kept copy that is not the running release was taken: %v %v", err, h.log)
	}
	h = newHost(t) // the kept copy is another version than the host reports
	if err := Apply(h.iso.root, h.keys(), "2.0.5", "x86_64", h.env()); err == nil || h.idx("quiesce") >= 0 {
		t.Errorf("a kept copy of another version was taken: %v", err)
	}
}

func TestAKeptCopyIsTrustedByTheHashItWasAcceptedWithEvenAfterAKeyRotation(t *testing.T) {
	h := newHost(t)
	if err := h.apply(); err != nil { // 2.0.0 -> 2.1.0: previous is now 2.1.0, signed by the old key
		t.Fatal(err)
	}
	// the next medium is signed by a new key; the old key is no longer trusted
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	next := newRig(t)
	next.pub, next.priv = newPub, newPriv
	next.m.Version, next.m.MinFrom = "2.2.0", "2.1.0"
	next.carry(t, release("2.2.0-1", "6.1.6-1", "26.3.1.6-1"))
	h.mounts = "36 1 7:0 / " + next.root + " ro,nodev,nosuid,noexec - iso9660 /dev/loop0 ro\n"
	h.healthy = []bool{true}
	h.log = nil
	if err := Apply(next.root, []ed25519.PublicKey{newPub}, "2.1.0", "x86_64", h.env()); err != nil {
		t.Fatalf("a key rotation blocks the upgrade: %v\n%v", err, h.log)
	}
	// a kept copy that was changed on the disk is still refused, whoever signed it
	h2 := newHost(t)
	if err := h2.apply(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h2.stage, "previous/repo/osbc-2.1.0-1.x86_64.rpm"), []byte("tampered"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := openPrevious(h2.stage, nil); err == nil {
		t.Error("a changed kept copy was trusted")
	}
}

func TestAnActiveNodeThatCannotBeQuiescedIsNotUpgraded(t *testing.T) {
	h := newHost(t)
	h.fail["quiesce"] = errors.New("the active node of a pair is not quiesced")
	if err := h.apply(); err == nil || h.idx("dnf") >= 0 || h.idx("restart") >= 0 || h.resumed != 0 {
		t.Errorf("%v %v", err, h.log)
	}
	if _, err := os.Stat(filepath.Join(h.stage, journalFile)); err == nil {
		t.Error("a journal of an upgrade that never began was left")
	}
}

func TestAFailedHealthCheckRollsBackToTheKeptReleaseAndResumesOnlyWhenHealthy(t *testing.T) {
	h := newHost(t)
	h.healthy = []bool{false, true}
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("%v", err)
	}
	if h.installed["osbc"] != "2.0.0-1" || h.restored != 1 || h.resumed != 1 {
		t.Errorf("installed %v restored %d resumed %d: %v", h.installed, h.restored, h.resumed, h.log)
	}
	if h.idx("dnf downgrade") >= 0 {
		t.Error("the rollback used downgrade, which fails when nothing is lower")
	}
	if v := h.previousVersion(); v != "2.0.0" {
		t.Errorf("previous: %s", v)
	}
	if _, err := os.Stat(filepath.Join(h.stage, journalFile)); err == nil {
		t.Error("the journal was kept after a rollback that worked")
	}
}

func TestAPackageTransactionThatFailsBeforeChangingAnythingEndsHealthyAndResumed(t *testing.T) {
	h := newHost(t)
	h.fail["dnf upgrade"] = errors.New("depsolve failed") // nothing is installed: there is nothing lower to go back to
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "rolled back") || h.resumed != 1 {
		t.Fatalf("%v resumed %d: %v", err, h.resumed, h.log)
	}
}

func TestAPartialTransactionOrASkippedPackageIsPutRight(t *testing.T) {
	h := newHost(t)
	h.skip = "kamailio" // an exclude in dnf.conf: the transaction ends well and kamailio did not move
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a package that did not move was taken: %v", err)
	}
	if h.idx("restart") >= 0 && h.idx("restart") < h.idx("dnf distro-sync") {
		t.Errorf("the new release was restarted with a package missing: %v", h.log)
	}
	if h.installed["osbc"] != "2.0.0-1" {
		t.Errorf("osbc stayed on the new release: %v", h.installed)
	}
	if v := h.previousVersion(); v != "2.0.0" {
		t.Errorf("previous: %s", v)
	}
}

func TestABadConfigurationRollsBackBeforeAnyRestart(t *testing.T) {
	h := newHost(t)
	h.fail["check"] = errors.New("it failed")
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("%v", err)
	}
	down := h.idx("dnf distro-sync")
	first := h.idx("restart")
	if down < 0 || (first >= 0 && first < down) {
		t.Errorf("the new release was restarted before the way back: %v", h.log)
	}
}

func TestARollbackThatFailsLeavesTheNodeQuiescedAndTheJournalForRecovery(t *testing.T) {
	h := newHost(t)
	h.healthy = []bool{false, false}
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "NOT rolled back") {
		t.Fatalf("%v", err)
	}
	if h.resumed != 0 || !h.auditHas("rollback-failed") {
		t.Errorf("resumed %d audits %v", h.resumed, h.audits)
	}
	if _, err := os.Stat(filepath.Join(h.stage, journalFile)); err != nil {
		t.Error("no journal is left to recover from")
	}
	// the next upgrade is refused until the node is recovered
	h.healthy = []bool{true}
	if err := h.apply(); err == nil || !h.auditHas("upgrade-refused reason=unfinished") {
		t.Errorf("an upgrade went on top of an unfinished one: %v", err)
	}
	// and recovery puts the node right
	if err := Recover(h.keys(), h.env()); err != nil {
		t.Fatalf("recover: %v\n%v", err, h.log)
	}
	if h.installed["osbc"] != "2.0.0-1" || h.resumed != 1 {
		t.Errorf("installed %v resumed %d", h.installed, h.resumed)
	}
	if _, err := os.Stat(filepath.Join(h.stage, journalFile)); err == nil {
		t.Error("the journal was kept after recovery")
	}
	if err := Recover(h.keys(), h.env()); err == nil {
		t.Error("recovery with nothing to recover from was taken")
	}
}

// Killed while it waited for calls to end: nothing was installed and there is no journal, and the configuration must not stay frozen for ever.
func TestAnUpgradeKilledBeforeItInstalledAnythingIsClearedByTheRecovery(t *testing.T) {
	h := newHost(t)
	h.frozen = true
	if err := Recover(h.keys(), h.env()); !errors.Is(err, ErrOnlyStarted) || h.frozen {
		t.Errorf("%v, frozen %v", err, h.frozen)
	}
	if err := Recover(h.keys(), h.env()); err == nil || errors.Is(err, ErrOnlyStarted) {
		t.Errorf("nothing to recover: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.stage, journalFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.frozen = true
	if err := Recover(h.keys(), h.env()); err == nil || !h.frozen {
		t.Errorf("a journal that cannot be read: %v, frozen %v", err, h.frozen)
	}
}

func TestAPowerLossInTheMiddleOfAnUpgradeIsRecoveredByARollback(t *testing.T) {
	for _, at := range []string{"dnf upgrade", "health"} {
		h := newHost(t)
		if !h.applyCrashing(at) {
			t.Fatalf("%s: no crash", at)
		}
		if err := h.apply(); err == nil {
			t.Errorf("%s: an upgrade went on top of a half one", at)
		}
		if err := Recover(h.keys(), h.env()); err != nil {
			t.Fatalf("%s: %v\n%v", at, err, h.log)
		}
		if h.installed["osbc"] != "2.0.0-1" || h.resumed != 1 || h.previousVersion() != "2.0.0" {
			t.Errorf("%s: installed %v resumed %d previous %s", at, h.installed, h.resumed, h.previousVersion())
		}
	}
}

func TestAPowerLossAfterTheHealthCheckFinishesTheUpgradeInsteadOfUndoingIt(t *testing.T) {
	h := newHost(t)
	env := h.env()
	env.Resume = func() error { panic(crash{}) } // the host dies as the node is resumed
	func() {
		defer func() { _ = recover() }()
		_ = Apply(h.iso.root, h.keys(), "2.0.0", "x86_64", env)
	}()
	if err := Recover(h.keys(), h.env()); err != nil {
		t.Fatalf("%v\n%v", err, h.log)
	}
	if h.installed["osbc"] != "2.1.0-1" || h.resumed != 1 || h.previousVersion() != "2.1.0" {
		t.Errorf("installed %v resumed %d previous %s", h.installed, h.resumed, h.previousVersion())
	}
}

func TestAPowerLossBetweenTheTwoRenamesOfTheRotationLeavesAWayBack(t *testing.T) {
	h := newHost(t)
	rotateHook = func() { panic(crash{}) } // between previous -> previous.old and staging -> previous
	t.Cleanup(func() { rotateHook = nil })
	func() {
		defer func() { _ = recover() }()
		_ = h.apply()
	}()
	rotateHook = nil
	if err := Recover(h.keys(), h.env()); err != nil {
		t.Fatalf("%v\n%v", err, h.log)
	}
	if v := h.previousVersion(); v != "2.1.0" {
		t.Errorf("previous: %s", v)
	}
	for _, n := range []string{"previous.old", "staging"} {
		if _, err := os.Stat(filepath.Join(h.stage, n)); err == nil {
			t.Errorf("%s was left", n)
		}
	}
}

func TestOnlyOneUpgradeRunsAtATime(t *testing.T) {
	h := newHost(t)
	env := h.env()
	env.Lock = func() (func(), error) { return nil, errors.New("another upgrade is running") }
	if err := Apply(h.iso.root, h.keys(), "2.0.0", "x86_64", env); err == nil || len(h.log) != 0 {
		t.Errorf("%v %v", err, h.log)
	}
}

func TestADowngradeOrADevelopmentHostIsRefusedBeforeAnythingRuns(t *testing.T) {
	h := newHost(t)
	for _, cur := range []string{"2.1.0", "2.2.0", "dev", "1.0.0"} {
		if err := Apply(h.iso.root, h.keys(), cur, "x86_64", h.env()); err == nil {
			t.Errorf("%s was upgraded", cur)
		}
	}
	if len(h.log) != 0 {
		t.Errorf("%v", h.log)
	}
}

// Calls that did not end in time change nothing yet: the node goes back to taking calls and nothing was installed or downgraded.
func TestCallsThatDoNotEndInTimeStopTheUpgradeBeforeAnythingIsInstalled(t *testing.T) {
	h := newHost(t)
	h.fail["drain"] = errors.New("calls are still up")
	if err := h.apply(); err == nil {
		t.Fatal("taken")
	}
	if h.idx("dnf") >= 0 || h.resumed != 1 {
		t.Errorf("resumed %d: %v", h.resumed, h.log)
	}
}

func TestTheNamesOfPackagesAreReadFromTheirFiles(t *testing.T) {
	for in, want := range map[string]string{
		"osbc-2.1.0-1.x86_64.rpm":                       "osbc 2.1.0-1",
		"osbc-2.1.0-0.test.x86_64.rpm":                  "osbc 2.1.0-0.test",
		"kamailio-6.1.5-1.el9.x86_64.rpm":               "kamailio 6.1.5-1.el9",
		"ngcp-rtpengine-26.3.1.5-2.x86_64.rpm":          "ngcp-rtpengine 26.3.1.5-2",
		"ngcp-rtpengine-kmod-src-26.3.1.5-2.noarch.rpm": "ngcp-rtpengine-kmod-src 26.3.1.5-2",
		"rtpengine-26.3.1.5-2.x86_64.rpm":               "",
		"kamailio-tls-6.1.5-1.x86_64.rpm":               "kamailio-tls 6.1.5-1",
		"kamailio-lost-6.1.5-1.x86_64.rpm":              "",
		"osbc-2.1.0.x86_64.rpm":                         "",
		"repomd.xml":                                    "",
		"../osbc-2.1.0-1.x86_64.rpm":                    "",
		"unrelated-1.0-1.x86_64.rpm":                    "",
	} {
		n, v, ok := parseRPMName(in)
		got := ""
		if ok {
			got = n + " " + v
		}
		if got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// The tool asks the package manager of the host for these names, and one that is not installed refuses every upgrade: they are the ones the image is made of.
func TestThePackagesAreThoseTheImageInstalls(t *testing.T) {
	want := []string{"osbc"}
	list, err := os.ReadFile("../../packaging/rpms.list")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^kamailio (\S+)-[^-\s]+-[^-\s]+$`).FindAllStringSubmatch(string(list), -1) {
		want = append(want, m[1])
	}
	image, err := os.ReadFile("../../packaging/sbc/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\s+set -- /tmp/rtpengine/([a-z-]+)-"`).FindAllStringSubmatch(string(image), -1) {
		want = append(want, m[1])
	}
	got := slices.Clone(Packages)
	slices.Sort(got)
	slices.Sort(want)
	if len(want) != 6 || !slices.Equal(got, want) {
		t.Errorf("the tool moves %v, the image installs %v", got, want)
	}
}

// The package puts the ownership and the units right when its own transaction ends, but it is not in every transaction (the way back from a host where only another
// package was moved), and the package manager does not say when that failed. So it is a step of its own, after the packages and before anything reads what it sets.
func TestTheHostIsSettledAfterEveryTransactionAndItsFailureCounts(t *testing.T) {
	h := newHost(t)
	if err := h.apply(); err != nil {
		t.Fatal(err)
	}
	if a, b, c := h.idx("dnf upgrade"), h.idx("settle"), h.idx("check"); a < 0 || b < a || c < b {
		t.Errorf("%v", h.log)
	}
	h = newHost(t)
	h.healthy = []bool{false, true}
	if err := h.apply(); err == nil {
		t.Fatal("taken")
	}
	n, sync := 0, h.idx("dnf distro-sync")
	for i, c := range h.log {
		if c == "settle" && i > sync {
			n++
			if i > h.idx("restore-config") {
				t.Error("settled after the configuration was put back")
			}
		}
	}
	if sync < 0 || n != 1 {
		t.Errorf("the way back: %v", h.log)
	}
	h = newHost(t)
	h.fail["settle"] = errors.New("a unit is missing")
	if err := h.apply(); err == nil || h.resumed != 0 || !h.auditHas("rollback-failed") {
		t.Errorf("a host that is not settled: %v, resumed %d", err, h.resumed)
	}
}

// A medium that lacks a package would become the release to go back to, and a later way back would leave that package at the newer version and call it done.
func TestAMediumThatLacksAPackageIsRefused(t *testing.T) {
	for _, n := range Packages {
		h := newHost(t)
		v := release("2.1.0-1", "6.1.5-1", "26.3.1.5-1")
		delete(v, n)
		h.iso.carry(t, v)
		if err := h.apply(); err == nil || h.idx("dnf") >= 0 || h.idx("quiesce") >= 0 {
			t.Errorf("without %s: %v %v", n, err, h.log)
		}
	}
	h := newHost(t)
	h.iso.carry(t, release("2.0.9-1", "6.1.5-1", "26.3.1.5-1")) // the manifest says 2.1.0
	if err := h.apply(); err == nil || h.idx("quiesce") >= 0 {
		t.Errorf("a package of another version than the medium's: %v", err)
	}
}

// The mark in the manifest and the name of the package say the same: a test build is not taken as a release, nor a release from a test medium, and a build of a developer
// from none.
func TestThePackageIsOfTheKindTheMediumSays(t *testing.T) {
	for v, kind := range map[string]string{"2.1.0-1": "release", "2.1.0-0.test": "test", "2.1.0-0.dev": "", "2.1.0-1.1": "", "2.1.0-2": ""} {
		for _, test := range []bool{false, true} {
			h := newHost(t)
			h.iso.m.Test = test
			h.iso.carry(t, release(v, "6.1.5-1", "26.3.1.5-1"))
			env := h.env()
			env.TakeTest = true
			err := Apply(h.iso.root, h.keys(), "2.0.0", "x86_64", env)
			if good := kind == map[bool]string{false: "release", true: "test"}[test]; (err == nil) != good || !good && h.idx("quiesce") >= 0 {
				t.Errorf("%s on a medium with test=%v: %v", v, test, err)
			}
		}
	}
}

// Test media of before had the name of a release. A host that runs one is not kept from its next upgrade.
func TestAnOlderTestReleaseCanBeUpgraded(t *testing.T) {
	h := newHost(t)
	old := &rig{root: t.TempDir(), pub: h.iso.pub, priv: h.iso.priv}
	old.m = Manifest{Format: 1, Product: "osbc", Version: "2.0.0", MinFrom: "1.0.0", Arch: "x86_64", Released: "2026-06-01", Test: true}
	old.carry(t, release("2.0.0-1", "6.1.4-1", "26.3.1.4-1"))
	if err := os.RemoveAll(filepath.Join(h.stage, "previous")); err != nil {
		t.Fatal(err)
	}
	if _, err := Stage(old.root, h.keys(), filepath.Join(h.stage, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(); err != nil {
		t.Error(err)
	}
}

// The package manager does not make what it writes durable. What repairs the host is outside of the packages before they are touched, and goes when the upgrade ended,
// however it ended; and what was installed is on the disk before anything is built on it.
func TestTheRescueIsThereFromBeforeThePackagesUntilTheEnd(t *testing.T) {
	h := newHost(t)
	if err := h.apply(); err != nil {
		t.Fatal(err)
	}
	if a, b, c, d := h.idx("rescue true"), h.idx("dnf upgrade"), h.idx("sync"), h.idx("settle"); a < 0 || b < a || c < b || d < c || h.rescue {
		t.Errorf("%v", h.log)
	}
	h = newHost(t)
	h.healthy = []bool{false, true}
	if err := h.apply(); err == nil || h.rescue {
		t.Errorf("after the way back: %v %v", err, h.log)
	}
	h = newHost(t)
	h.fail["dnf distro-sync"] = errors.New("no")
	h.healthy = []bool{false}
	if err := h.apply(); err == nil || !h.rescue {
		t.Errorf("a way back that failed is not at its end: %v", h.log)
	}
	h = newHost(t)
	h.fail["rescue"] = errors.New("no room")
	if err := h.apply(); err == nil || h.idx("dnf") >= 0 || h.resumed != 1 {
		t.Errorf("without it nothing is installed: %v %v", err, h.log)
	}
}

func TestRepairPutsTheKeptPackagesBackOverDamagedFiles(t *testing.T) {
	h := lostWrites(t)
	again, err := Repair(h.keys(), h.env())
	if err != nil || !again || len(h.reinstalled) != len(Packages) || h.idx("sync") < h.idx("reinstall") {
		t.Fatalf("%v %v %v %v", again, err, h.reinstalled, h.log)
	}
	for _, p := range h.reinstalled {
		if !strings.HasPrefix(p, filepath.Join(h.stage, "previous", "repo")+"/") {
			t.Errorf("%s is not of the kept release", p)
		}
	}
	// the next boot finds nothing damaged, and the recovery takes the ordinary way back
	if again, err := Repair(h.keys(), h.env()); err != nil || again {
		t.Errorf("a second time: %v %v", again, err)
	}
	h.healthy = []bool{true}
	if err := Recover(h.keys(), h.env()); err != nil || h.rescue || h.resumed != 1 {
		t.Errorf("%v rescue %v resumed %d", err, h.rescue, h.resumed)
	}
}

func TestRepairNeverStartsTheHostAgainForNothing(t *testing.T) {
	h := newHost(t)
	h.damaged = true
	if again, err := Repair(h.keys(), h.env()); err != nil || again || h.idx("reinstall") >= 0 {
		t.Errorf("no upgrade is under way: %v %v", again, err)
	}
	for name, set := range map[string]func(h *host){
		"still damaged":     func(h *host) { h.stillDamaged = true },
		"not reinstalled":   func(h *host) { h.fail["reinstall"] = errors.New("no") },
		"cannot be checked": func(h *host) { h.fail["damaged"] = errors.New("no") },
		"three times before": func(h *host) {
			j, err := readJournal(h.stage)
			if err != nil {
				panic(err)
			}
			j.Repairs = maxRepairs
			if err := writeJournal(h.stage, j); err != nil {
				panic(err)
			}
		},
		"no kept release": func(h *host) { _ = os.RemoveAll(filepath.Join(h.stage, "previous")) },
	} {
		h := lostWrites(t)
		set(h)
		if again, err := Repair(h.keys(), h.env()); err == nil || again {
			t.Errorf("%s: again %v, %v (it would start again and again)", name, again, err)
		}
	}
}

// A service that the new release broke is not running when the way back begins: what has to run is what ran before the packages were touched.
func TestTheWayBackStartsWhatRanBeforeTheUpgrade(t *testing.T) {
	check := func(name string, h *host) {
		t.Helper()
		if len(h.asked) == 0 {
			t.Fatalf("%s: nothing was restarted", name)
		}
		for _, s := range h.asked {
			if strings.Join(s.Units, " ") != "osbc-api.service osbc-firewall.service" || strings.Join(s.Helpers, " ") != "osbc-lost.service" {
				t.Errorf("%s: %+v", name, s)
			}
		}
	}
	h := newHost(t)
	h.healthy = []bool{false, true}
	if err := h.apply(); err == nil || len(h.asked) != 2 || h.idx("running") > h.idx("dnf upgrade") {
		t.Errorf("%v %v", err, h.log)
	}
	check("rollback", h)
	h = newHost(t)
	if !h.applyCrashing("dnf upgrade") {
		t.Fatal("no crash")
	}
	h.healthy = []bool{true}
	if err := Recover(h.keys(), h.env()); err != nil {
		t.Fatal(err)
	}
	check("after a power loss", h)
	h = newHost(t)
	h.fail["running"] = errors.New("no systemd")
	if err := h.apply(); err == nil || h.idx("dnf") >= 0 || h.resumed != 1 {
		t.Errorf("not known what runs: %v %v", err, h.log)
	}
}

// The record of the packages can say the kept release while the files are empty: a transaction then does nothing, and the versions are right.
func TestTheWayBackNeverTakesCallsOnDamagedFiles(t *testing.T) {
	h := newHost(t)
	if !h.applyCrashing("dnf upgrade") {
		t.Fatal("no crash")
	}
	h.damaged, h.healthy = true, []bool{true}
	if err := Recover(h.keys(), h.env()); err != nil || len(h.reinstalled) != len(Packages) || h.idx("settle") < h.idx("reinstall") {
		t.Errorf("%v %v", err, h.log)
	}
	h = newHost(t)
	if !h.applyCrashing("dnf upgrade") {
		t.Fatal("no crash")
	}
	h.damaged, h.stillDamaged = true, true
	if err := Recover(h.keys(), h.env()); err == nil || h.resumed != 0 || h.idx("restart") >= 0 {
		t.Errorf("%v resumed %d", err, h.resumed)
	}
}

func TestEveryRepairIsCountedBeforeItIsMade(t *testing.T) {
	h := lostWrites(t)
	env := h.env()
	env.Reinstall = func([]string) error {
		if j, err := readJournal(h.stage); err != nil || j.Repairs != 1 || len(j.Services.Units) == 0 {
			t.Errorf("%+v %v", j, err)
		}
		return nil
	}
	_, _ = Repair(h.keys(), env)
}

// The audit line of a failure is what an operator has when the terminal is gone: the reason comes last in the text, and a short cut loses it.
func TestTheAuditLineKeepsTheReason(t *testing.T) {
	err := fmt.Errorf("the ownership, the folders or the units could not be put right: %w", errors.New("upgrade: osbc-settle did not end in time"))
	if got := clip(err); !strings.HasSuffix(got, "did not end in time") {
		t.Errorf("%q", got)
	}
	if got := clip(errors.New("a\nb\x1b" + strings.Repeat("x", 500))); len(got) > 220 || strings.ContainsAny(got, "\n\x1b") {
		t.Errorf("%d %q", len(got), got)
	}
}
