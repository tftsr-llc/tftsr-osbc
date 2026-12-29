// SPDX-License-Identifier: AGPL-3.0-only

// Tests of the kernel forwarding switch of the RTPEngine package: forwarding.sh decides at each start whether the daemon forwards media in
// the kernel (the nft_rtpengine module) or in userspace, start.sh runs the daemon with that choice, and the units and drop-ins hold them
// together. The installed scripts have fixed paths (they run as root, and the unit's environment file must not change them). The tests run
// copies of them in which those paths point at fake programs and at a directory of the test.
package rtpengine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	forwardingScript = "forwarding.sh"
	startScript      = "start.sh"
)

// The fakes are the programs the scripts call; each one appends its arguments to the log.
// The module's sysfs directory appears when it loads and goes when it is removed, as the kernel does it.
const fakeModprobe = `#!/bin/sh
echo "modprobe $*" >> "$FAKE_LOG"
[ "${FAKE_MODPROBE_RC:-0}" = 0 ] || exit "${FAKE_MODPROBE_RC:-0}"
mkdir -p "$FAKE_SYSMOD"
`

// A module whose table 0 still exists is in use: the fake refuses to unload it, as the kernel does. The table goes with the "del 0" text
// command written to the control file.
const fakeRmmod = `#!/bin/sh
echo "rmmod $*" >> "$FAKE_LOG"
[ "${FAKE_RMMOD_RC:-0}" = 0 ] || exit "${FAKE_RMMOD_RC:-0}"
if [ -e "$FAKE_STATUS" ] && ! grep -qx 'del 0' "$FAKE_CONTROL" 2>/dev/null; then
    echo "rmmod: ERROR: Module nft_rtpengine is in use" >&2
    exit 1
fi
rm -rf "$FAKE_SYSMOD"
`

// The rules of the module are the chain rtpengine_0 of the filter tables: "nft list chain" finds it when FAKE_CHAIN_RC is 0 (the default
// is 1: no chain, so no rules).
// With FAKE_JUMP_HANDLE set, the INPUT chain lists the module's jump rule with that handle (nft -a), as the kernel shows it.
const fakeNft = `#!/bin/sh
echo "nft $*" >> "$FAKE_LOG"
case "$*" in
*"-a list chain"*INPUT*)
    [ -n "${FAKE_INPUT_EXTRA:-}" ] && printf '%b\n' "$FAKE_INPUT_EXTRA"
    [ -n "${FAKE_JUMP_HANDLE:-}" ] && echo "  udp dport 16384-65535 jump rtpengine_0 comment \"rtpengine-media\" # handle $FAKE_JUMP_HANDLE"
    exit "${FAKE_INPUT_RC:-0}" ;;
*"list chain"*) exit "${FAKE_CHAIN_RC:-1}" ;;
esac
exit "${FAKE_NFT_RC:-0}"
`

// fakeDate is the run clock: it moves by FAKE_CLOCK_STEP seconds at each call (none by default), so a test can make a run's deadline pass.
const fakeDate = `#!/bin/sh
c=$(cat "$FAKE_CLOCK" 2>/dev/null || echo 1000000)
echo "$c"
echo $((c + ${FAKE_CLOCK_STEP:-0})) > "$FAKE_CLOCK"
`

const fakeLogger = `#!/bin/sh
echo "logger $*" >> "$FAKE_LOG"
`

const fakeID = `#!/bin/sh
echo "${FAKE_UID:-0}"
`

// fakeTimeout records the seconds and runs the command, as timeout does.
const fakeTimeout = `#!/bin/sh
echo "timeout $1" >> "$FAKE_LOG"
shift
exec "$@"
`

const fakeDaemon = `#!/bin/sh
echo "rtpengine $*" >> "$FAKE_LOG"
case "$*" in
*--nftables-start*) exit "${FAKE_NFTSTART_RC:-0}" ;;
*--nftables-stop*) exit "${FAKE_NFTSTOP_RC:-0}" ;;
esac
exit 0
`

// forwardingEnv is the fake system a test runs the scripts in.
type forwardingEnv struct {
	dir    string // the fake programs and the installed copies of the scripts
	log    string
	runDir string // the state directory (the unit's RuntimeDirectory)
	state  string // the forwarding state file
	proc   string // the module's procfs tree
	sysmod string // the module's sysfs directory: present while the module is loaded
	config string // the daemon's configuration file (the media port range)
}

// uid is the numeric owner of the test's files: the fake id reports it as the daemon's user, so the procfs tree belongs to the daemon.
var uid = strconv.Itoa(os.Getuid())

func newForwardingEnv(t *testing.T) forwardingEnv {
	t.Helper()
	dir := t.TempDir()
	e := forwardingEnv{
		dir:    dir,
		log:    filepath.Join(dir, "log"),
		runDir: filepath.Join(dir, "run", "rtpengine-forwarding"),
		proc:   filepath.Join(dir, "proc", "rtpengine"),
		sysmod: filepath.Join(dir, "sys", "nft_rtpengine"),
		config: filepath.Join(dir, "rtpengine.conf"),
	}
	e.state = filepath.Join(e.runDir, "forwarding.env")
	if err := os.WriteFile(e.config, []byte("interface = 127.0.0.1\nport-min = 16384\nport-max = 65535\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"modprobe": fakeModprobe, "rmmod": fakeRmmod, "nft": fakeNft, "logger": fakeLogger, "date": fakeDate,
		"id": fakeID, "timeout": fakeTimeout, "rtpengine": fakeDaemon,
	} {
		if err := os.WriteFile(e.fake(name), []byte(body), 0o755); err != nil { //nolint:gosec // G306: fake programs must be executable; the directory is t.TempDir()
			t.Fatal(err)
		}
	}
	return e
}

func (e forwardingEnv) fake(name string) string {
	return filepath.Join(e.dir, "fake-"+name)
}

// install returns a copy of a script with the fixed paths of the installed one replaced by the fakes and the test's directories.
func (e forwardingEnv) install(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name) //nolint:gosec // G304: name is one of the package's own scripts, given by the tests
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, r := range [][2]string{
		{"/run/rtpengine-forwarding", e.runDir},
		{"/proc/rtpengine", e.proc},
		{"/sys/module/nft_rtpengine", e.sysmod},
		{"/usr/sbin/modprobe", e.fake("modprobe")},
		{"/usr/sbin/rmmod", e.fake("rmmod")},
		{"/usr/sbin/nft", e.fake("nft")},
		{"/usr/bin/timeout", e.fake("timeout")},
		{"/usr/bin/id", e.fake("id")},
		{"/usr/bin/logger", e.fake("logger")},
		{"/usr/bin/rtpengine", e.fake("rtpengine")},
		{"/etc/rtpengine/rtpengine.conf", e.config},
		{"/usr/bin/date", e.fake("date")},
	} {
		s = strings.ReplaceAll(s, r[0], r[1])
	}
	out := filepath.Join(e.dir, "installed-"+name) //nolint:gosec // G703: name is a script name given by the tests, not input
	if err := os.WriteFile(out, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

// run runs an installed script (through its copy) and returns its combined output and exit status. The scripts run with the unit's
// umask, so that a file they make is only as readable as it is in the unit.
func (e forwardingEnv) run(t *testing.T, env []string, script string, args ...string) (string, int) {
	t.Helper()
	cp := e.install(t, script)
	cmd := exec.CommandContext(context.Background(), "sh", append([]string{"-c", `umask 0077 && exec sh "$0" "$@"`, cp}, args...)...) //nolint:gosec // G204: test-only script copy and arguments
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"), "FAKE_LOG=" + e.log, "FAKE_SYSMOD=" + e.sysmod, "FAKE_CONTROL=" + filepath.Join(e.proc, "control"),
		"FAKE_STATUS=" + filepath.Join(e.proc, "0", "status"), "FAKE_UID=" + uid, "FAKE_CLOCK=" + filepath.Join(e.dir, "clock"),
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

func (e forwardingEnv) stateFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.state)
	if err != nil {
		t.Fatalf("no state file: %v", err)
	}
	return string(b)
}

func (e forwardingEnv) logged(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func (e forwardingEnv) seed(t *testing.T, content string) {
	t.Helper()
	if err := os.MkdirAll(e.runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.state, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// loadModule makes the module look loaded (its sysfs directory and procfs tree), as an earlier start would have left it.
func (e forwardingEnv) loadModule(t *testing.T) {
	t.Helper()
	for _, d := range []string{e.sysmod, e.proc} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.proc, "control"), nil, 0o600); err != nil { // the module's control file
		t.Fatal(err)
	}
}

func mustContain(t *testing.T, what, s, sub string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Errorf("%s: want %q in:\n%s", what, sub, s)
	}
}

// mustPrecede checks that the first line containing first comes before the first line containing second.
func mustPrecede(t *testing.T, log, first, second string) {
	t.Helper()
	a, b := strings.Index(log, first), strings.Index(log, second)
	if a < 0 || b < 0 || a > b {
		t.Errorf("want %q before %q in:\n%s", first, second, log)
	}
}

const (
	stopRules  = "rtpengine --table=0 --nftables-chain=rtpengine_0 --nftables-base-chain=none --nftables-stop"
	startRules = "rtpengine --table=0 --nftables-chain=rtpengine_0 --nftables-base-chain=none --nftables-start"
)

func TestTheModuleIsUsedWhenItLoads(t *testing.T) {
	e := newForwardingEnv(t)
	// the module is not loaded yet, and its procfs tree appears when it loads (the fake modprobe does not make it: the tree is made here)
	if err := os.MkdirAll(e.proc, 0o750); err != nil {
		t.Fatal(err)
	}
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	info, err := os.Stat(e.state)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o044 != 0o044 {
		t.Errorf("the daemon (user ngcp-rtpengine) reads the state file, so it must be world-readable: %v", info.Mode().Perm())
	}
	if got := e.stateFile(t); got != "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n" {
		t.Fatalf("state:\n%s", got)
	}
	log := e.logged(t)
	mustContain(t, "modprobe", log, "modprobe nft_rtpengine proc_uid="+uid+" proc_gid="+uid)
	mustContain(t, "tables", log, "nft add table ip filter")
	mustContain(t, "tables", log, "nft add table ip6 filter")
	// the rules are not made here: the daemon deletes its table at startup, and a rule that refers to the table would make that fail
	// (EBUSY). They are made after the daemon is ready (make-rules), and cleared before it starts (clear-rules).
	if strings.Contains(log, startRules) {
		t.Errorf("start must not make the rules:\n%s", log)
	}
}

func TestTheRulesAreMadeOnlyAfterTheDaemonIsReady(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t) // the procfs tree is the daemon's: make-rules checks it
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	out, code := e.run(t, nil, forwardingScript, "make-rules")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "rules", e.logged(t), startRules)
}

func TestNoRulesAreMadeInUserspaceMode(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	if _, code := e.run(t, nil, forwardingScript, "make-rules"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(e.logged(t), "nftables-start") {
		t.Errorf("userspace mode makes no rules:\n%s", e.logged(t))
	}
}

func TestRulesThatCannotBeMadeFailTheUnit(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	out, code := e.run(t, []string{"FAKE_NFTSTART_RC=1"}, forwardingScript, "make-rules")
	if code == 0 {
		t.Fatalf("rules that cannot be made must fail the start, so that the fallback runs: %s", out)
	}
	mustContain(t, "attempt", e.logged(t), startRules)
}

// Rules that cannot be removed before the daemon starts must not stop the relay: the start is userspace (the daemon does not use table 0
// then), the rules are flushed where they can be, and the reason is logged. systemd would fail the unit at ExecStartPre= otherwise.
func TestRulesThatCannotBeClearedLeaveTheRelayInUserspace(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	e.loadModule(t)
	out, code := e.run(t, []string{"FAKE_NFTSTOP_RC=1", "FAKE_CHAIN_RC=0"}, forwardingScript, "clear-rules")
	if code != 0 {
		t.Fatalf("rules that cannot be removed must not fail the unit: exit %d: %s", code, out)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	mustContain(t, "reason", e.logged(t), "KERNEL FORWARDING NOT USED")
	mustContain(t, "flush", e.logged(t), "nft flush chain ip filter rtpengine_0")
}

// Rules that survive the flush would carry a new call's audio to the peers of an old one: the table is killed (whatever its references),
// and the operator is told at crit.
func TestRulesThatSurviveAFlushKillTheTableAndLogAtCrit(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	e.loadModule(t)
	e.writeStatus(t, 4, 2)
	out, code := e.run(t, []string{"FAKE_NFTSTOP_RC=1", "FAKE_CHAIN_RC=0"}, forwardingScript, "clear-rules")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := e.controlWritten(t); got != "kill 0\n" {
		t.Fatalf("the table must be killed through the control file: %q", got)
	}
	mustContain(t, "crit", e.logged(t), "-p daemon.crit")
}

func TestTheRulesAreClearedBeforeTheDaemonStarts(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	e.loadModule(t) // rules left by an earlier daemon
	out, code := e.run(t, []string{"FAKE_CHAIN_RC=0"}, forwardingScript, "clear-rules")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "clear", e.logged(t), stopRules)
	if strings.Contains(e.logged(t), "rmmod") {
		t.Errorf("clear-rules only clears the rules, the module stays:\n%s", e.logged(t))
	}
}

func TestUserspaceWhenTheModuleDoesNotLoad(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	out, code := e.run(t, []string{"FAKE_MODPROBE_RC=1"}, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("a module that does not load must not fail the unit (exit %d): %s", code, out)
	}
	if got := e.stateFile(t); got != "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n" {
		t.Fatalf("state:\n%s", got)
	}
	mustContain(t, "visible fallback", e.logged(t), "logger -t rtpengine-forwarding -p daemon.warning")
	mustContain(t, "visible fallback", e.logged(t), "KERNEL FORWARDING NOT USED: the module nft_rtpengine does not load")
	if strings.Contains(e.logged(t), startRules) {
		t.Errorf("no rules are made without the module:\n%s", e.logged(t))
	}
}

func TestUserspaceWhenTheProcfsTreeIsMissing(t *testing.T) {
	e := newForwardingEnv(t) // modprobe succeeds but the tree is not there
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\n")
	mustContain(t, "reason", e.logged(t), "is loaded but its procfs tree is missing")
}

func TestUserspaceWhenTheTablesCannotBeMade(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	out, code := e.run(t, []string{"FAKE_NFT_RC=1"}, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\n")
	mustContain(t, "reason", e.logged(t), "the nftables tables of the module's rules cannot be made")
	// the module that was loaded for the attempt is unloaded again: a userspace daemon must not find its targets
	mustContain(t, "unload", e.logged(t), "rmmod nft_rtpengine")
}

func TestAStaleKernelStateIsClearedBeforeTheModuleLoadsAgain(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t) // a crashed daemon left the module, its targets and its rules
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	log := e.logged(t)
	mustPrecede(t, log, stopRules, "rmmod nft_rtpengine")
	mustPrecede(t, log, "rmmod nft_rtpengine", "modprobe nft_rtpengine")
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=kernel\n")
}

// writeStatus writes the status file of table 0 with the given module reference count and number of targets (as the module shows them).
func (e forwardingEnv) writeStatus(t *testing.T, refs, targets int) {
	t.Helper()
	dir := filepath.Join(e.proc, "0")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	status := "Refcount:    " + strconv.Itoa(refs) + "\nOpencount:   0\nTargets:     " + strconv.Itoa(targets) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
}

// controlWritten returns what was written to the control file of the module (the text commands).
func (e forwardingEnv) controlWritten(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.proc, "control"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A table whose references are more than the two of a table without rules has rules, or references that leaked (a delete refused by the
// module leaks one). Deleting it fails with EBUSY and leaks one more: the delete is not tried, and the relay runs in userspace.
func TestATableWithReferencesIsNotDeleted(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 4, 0)
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := e.controlWritten(t); strings.Contains(got, "del 0") {
		t.Errorf("a table with references must not be deleted: %q", got)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	mustContain(t, "reason", e.logged(t), "references")
	if strings.Contains(e.logged(t), "modprobe") {
		t.Errorf("the module is not loaded over its own state:\n%s", e.logged(t))
	}
}

// A table without rules has exactly two references (its entry and its own): then the delete succeeds, the module unloads, and the start
// loads it again in kernel mode.
func TestATableWithoutReferencesIsDeletedBeforeTheModuleUnloads(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 2, 3) // targets of an earlier call: the module forwards them while its rules exist; the rules are gone here
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := e.controlWritten(t); got != "del 0\n" {
		t.Fatalf("the table is deleted through the control file: %q", got)
	}
	log := e.logged(t)
	mustPrecede(t, log, "rmmod nft_rtpengine", "modprobe nft_rtpengine")
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=kernel\n")
}

// The rules are removed first: a chain that is still there after the daemon's stop and a flush is rules that may still forward. The start
// does not stop for that: the relay runs in userspace, the reason is logged, and no table is deleted under the rules.
func TestRulesThatRemainLeaveTheRelayInUserspaceAndTheTableStays(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 2, 1)
	out, code := e.run(t, []string{"FAKE_CHAIN_RC=0"}, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := e.controlWritten(t); strings.Contains(got, "del 0") {
		t.Errorf("no table may be deleted while its rules remain: %q", got)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	mustContain(t, "reason", e.logged(t), "rules of the module stay in place")
	mustContain(t, "flush", e.logged(t), "nft flush chain ip filter rtpengine_0")
}

// A module that cannot be unloaded after its table was deleted leaves the relay in userspace: the start never stops for it.
func TestAModuleThatCannotBeUnloadedLeavesTheRelayInUserspace(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 2, 0)
	out, code := e.run(t, []string{"FAKE_RMMOD_RC=1"}, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("a module that cannot be unloaded must not stop the start: exit %d: %s", code, out)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	mustContain(t, "reason", e.logged(t), "stays loaded")
	if strings.Contains(e.logged(t), "modprobe") {
		t.Errorf("the loaded module is not loaded again:\n%s", e.logged(t))
	}
}

// A delete that the control file refuses is logged. It is not silent, and the start does not stop for it.
func TestAFailedDeleteIsLoggedAndDoesNotStopTheStart(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 2, 0)
	// the control file as a directory: the write fails, as a refused write does
	if err := os.Remove(filepath.Join(e.proc, "control")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(e.proc, "control"), 0o750); err != nil {
		t.Fatal(err)
	}
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "logged", e.logged(t), "table 0 could not be deleted")
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
}

// A start never blocks the daemon: a module that cannot be cleared is a userspace start, whatever the state was.
func TestAStaleKernelStateNeverBlocksTheStart(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 4, 2) // rules and targets that cannot be removed
	out, code := e.run(t, []string{"FAKE_RMMOD_RC=1", "FAKE_CHAIN_RC=0"}, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("a stale kernel state must not fail the unit: exit %d: %s", code, out)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	if strings.Contains(e.stateFile(t), "blocked") {
		t.Errorf("the state must never be blocked:\n%s", e.stateFile(t))
	}
	if strings.Contains(e.logged(t), "modprobe") {
		t.Errorf("the module is not loaded over a stale state:\n%s", e.logged(t))
	}
}

func TestAUserspaceDecisionStandsUntilItIsReset(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n") // the fallback of an earlier crash
	e.loadModule(t)
	// the module is there (it is cleared, not loaded again): a restart of the unit must not return to kernel mode
	out, code := e.run(t, nil, forwardingScript, "start")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	if strings.Contains(e.logged(t), "modprobe") {
		t.Errorf("a userspace decision must not load the module again:\n%s", e.logged(t))
	}
	mustContain(t, "visible", e.logged(t), "KERNEL FORWARDING NOT USED")
}

func TestTheKernelTableGoesBeforeTheModule(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)        // table 0 of the earlier call still exists: it holds the module
	e.writeStatus(t, 2, 0) // and no rules refer to it, so its only references are its own
	out, code := e.run(t, nil, forwardingScript, "reset")
	if code != 0 {
		t.Fatalf("the module stays in use while table 0 exists: exit %d: %s", code, out)
	}
	b, err := os.ReadFile(filepath.Join(e.proc, "control"))
	if err != nil || string(b) != "del 0\n" {
		t.Fatalf("the table is deleted through the control file: %q %v", b, err)
	}
}

func TestResetClearsTheDecisionAndTheKernelState(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	e.loadModule(t)
	out, code := e.run(t, nil, forwardingScript, "reset")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(e.state); !os.IsNotExist(err) {
		t.Errorf("reset must remove the decision: %v", err)
	}
	mustContain(t, "reset", e.logged(t), stopRules)
	mustContain(t, "reset", e.logged(t), "rmmod nft_rtpengine")
	// the next start decides again
	if _, code := e.run(t, nil, forwardingScript, "start"); code != 0 {
		t.Fatalf("start after reset: exit %d", code)
	}
	mustContain(t, "state after reset", e.stateFile(t), "RTPENGINE_FORWARDING=kernel\n")
}

func TestAFailedKernelStartFallsBackToUserspace(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	e.loadModule(t)
	out, code := e.run(t, []string{"SERVICE_RESULT=exit-code"}, forwardingScript, "fallback")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := e.stateFile(t); got != "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n" {
		t.Fatalf("state:\n%s", got)
	}
	log := e.logged(t)
	mustContain(t, "cleared", log, stopRules)
	mustContain(t, "cleared", log, "rmmod nft_rtpengine")
	mustContain(t, "visible fallback", log, "KERNEL FORWARDING NOT USED: rtpengine stopped (exit-code) in kernel mode")
}

// The stop removes the rules and nothing else: systemd sends SIGTERM itself after ExecStop, so the script must never signal a process
// (the PID file is written by the daemon, which is not trusted with root's signals). The module's jump rule and chain go before the daemon.
func TestTheStopRemovesTheRulesAndSignalsNothing(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 4, 0)
	e.run(t, []string{"FAKE_CHAIN_RC=0", "FAKE_JUMP_HANDLE=7"}, forwardingScript, "clear-rules")
	log := e.logged(t)
	mustPrecede(t, log, "delete rule ip filter INPUT handle 7", stopRules)
	b, err := os.ReadFile(forwardingScript) //nolint:gosec // G304: the package's own script
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"kill -", "pidfile", "stop-daemon", "sleep "} {
		if strings.Contains(string(b), bad) {
			t.Errorf("forwarding.sh must not contain %q: the stop is systemd's to signal", bad)
		}
	}
}

// The module's jump rule is limited to the configured media port range, and is tagged so that it can be removed by handle.
func TestTheJumpRuleIsLimitedToTheMediaPortRange(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	if out, code := e.run(t, nil, forwardingScript, "make-rules"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	log := e.logged(t)
	mustContain(t, "ip jump", log, "nft insert rule ip filter INPUT udp dport 16384-65535 jump rtpengine_0 comment rtpengine-media")
	mustContain(t, "ip6 jump", log, "nft insert rule ip6 filter INPUT udp dport 16384-65535 jump rtpengine_0 comment rtpengine-media")
	mustPrecede(t, log, startRules, "insert rule ip filter INPUT")
	if strings.Contains(log, "udp dport 5060") || strings.Contains(log, "dport 1-") {
		t.Errorf("the jump must not match all UDP:\n%s", log)
	}
}

// A listing of the INPUT chain that cannot be read is a failure, not the absence of a jump: the rules are not made, and no rule is touched.
func TestAFailedListingOfTheInputChainStopsTheRulesBeingMade(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	out, code := e.run(t, []string{"FAKE_INPUT_RC=1", "FAKE_JUMP_HANDLE=7"}, forwardingScript, "make-rules")
	if code == 0 {
		t.Fatalf("make-rules succeeded although the INPUT chain could not be listed: %s", out)
	}
	log := e.logged(t)
	for _, bad := range []string{"delete rule", "insert rule", "--nftables-start"} {
		if strings.Contains(log, bad) {
			t.Errorf("%q must not run after a failed listing:\n%s", bad, log)
		}
	}
}

// Only the module's own jump is deleted. A rule whose comment only starts with the tag, or whose handle is not a number, is left alone.
func TestOnlyTheExactJumpIsDeleted(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	decoys := `    udp dport 5060 accept comment "rtpengine-media-old" # handle 9\n` +
		`    udp dport 16384-65535 jump rtpengine_0 comment "rtpengine-media" # handle 7x\n` +
		`    udp dport 16384-65535 jump rtpengine_0 comment "rtpengine-media" # handle 8 extra`
	out, code := e.run(t, []string{"FAKE_INPUT_EXTRA=" + decoys, "FAKE_JUMP_HANDLE=7"}, forwardingScript, "make-rules")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	log := e.logged(t)
	mustContain(t, "the exact jump", log, "delete rule ip filter INPUT handle 7\n")
	for _, bad := range []string{"handle 9", "handle 7x", "handle 8"} {
		if strings.Contains(log, bad) {
			t.Errorf("a rule that is not the exact jump was deleted (%q):\n%s", bad, log)
		}
	}
}

// The range is the daemon's own configuration, not a constant of the script.
func TestTheJumpRuleFollowsTheConfiguredPortRange(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	if err := os.WriteFile(e.config, []byte("port-min = 20000\nport-max = 21000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := e.run(t, nil, forwardingScript, "make-rules"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "range", e.logged(t), "udp dport 20000-21000 jump rtpengine_0")
}

// make-rules refuses to make the jump when the module's procfs tree is not the daemon's: the daemon's user must own the control files.
func TestMakeRulesRefusesAProcTreeThatIsNotTheDaemonsUser(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	other := strconv.Itoa(os.Getuid() + 1)
	_ = other
	out, code := e.run(t, []string{"FAKE_UID=" + other}, forwardingScript, "make-rules")
	if code == 0 {
		t.Fatalf("make-rules must refuse a foreign procfs owner: %s", out)
	}
	if strings.Contains(e.logged(t), "insert rule") || strings.Contains(e.logged(t), startRules) {
		t.Errorf("no rules are made on refusal:\n%s", e.logged(t))
	}
}

func TestAStopThatWasNotAFailureKeepsTheChoice(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	e.loadModule(t)
	if _, code := e.run(t, []string{"SERVICE_RESULT=success"}, forwardingScript, "fallback"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := e.stateFile(t); got != "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n" {
		t.Fatalf("a clean stop changed the mode:\n%s", got)
	}
	// a clean stop still clears the kernel: the rules of a daemon that is gone would forward to its last peers
	log := e.logged(t)
	mustContain(t, "cleared", log, stopRules)
	mustContain(t, "unloaded", log, "rmmod nft_rtpengine")
	if strings.Contains(log, "KERNEL FORWARDING NOT USED") {
		t.Errorf("a clean stop logged a fallback to userspace:\n%s", log)
	}
}

func TestAFailureInUserspaceModeChangesNothing(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	if _, code := e.run(t, []string{"SERVICE_RESULT=exit-code"}, forwardingScript, "fallback"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	mustContain(t, "state", e.stateFile(t), "RTPENGINE_FORWARDING=userspace\n")
	if strings.Contains(e.logged(t), "logger") {
		t.Errorf("logged a fallback that did not happen:\n%s", e.logged(t))
	}
}

func TestTheDaemonRunsWithTheKernelTableAndWithoutNetAdminInKernelMode(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=kernel\nRTPENGINE_TABLE=0\n")
	out, code := e.run(t, nil, startScript, "--config-file=/etc/rtpengine/rtpengine.conf", "--pidfile=/run/rtpengine/rtpengine.pid", "-f")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	// --nftables-chain= (empty): the daemon does not run nftables commands, so it needs no CAP_NET_ADMIN; the root step made the rules.
	// --xtables: with no rules to make, it is the only thing that makes the daemon create kernel table 0 itself (kernel_create_table, a
	// write to the control file as its own user). Without it the daemon cannot open table 0 at its start (the table is deleted first and
	// created only by a rule) and falls back to userspace inside itself.
	mustContain(t, "daemon", e.logged(t), "rtpengine --config-file=/etc/rtpengine/rtpengine.conf --pidfile=/run/rtpengine/rtpengine.pid -f --table=0 --xtables --nftables-chain=")
	if strings.Contains(e.logged(t), "setpriv") || strings.Contains(e.logged(t), "nft ") {
		t.Errorf("the daemon starts without a capability helper and without nftables commands:\n%s", e.logged(t))
	}
}

func TestTheDaemonRunsInUserspaceWithoutAHelper(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=userspace\nRTPENGINE_TABLE=-1\n")
	out, code := e.run(t, nil, startScript, "--config-file=/etc/rtpengine/rtpengine.conf", "-f")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	mustContain(t, "daemon", e.logged(t), "rtpengine --config-file=/etc/rtpengine/rtpengine.conf -f --table=-1")
	if strings.Contains(e.logged(t), "setpriv") {
		t.Errorf("no helper lowers the capabilities any more:\n%s", e.logged(t))
	}
}

func TestTheDaemonIsUserspaceWithoutAStateFile(t *testing.T) {
	e := newForwardingEnv(t) // the forwarding unit did not run
	if _, code := e.run(t, nil, startScript, "-f"); code != 0 {
		t.Fatal("no state file must start the daemon in userspace")
	}
	mustContain(t, "daemon", e.logged(t), "rtpengine -f --table=-1")
}

// A state file of an earlier version, which blocked the daemon, runs the daemon in userspace: the relay is never blocked.
func TestTheDaemonStartsInUserspaceOverALegacyBlockedState(t *testing.T) {
	e := newForwardingEnv(t)
	e.seed(t, "RTPENGINE_FORWARDING=blocked\nRTPENGINE_TABLE=-1\n")
	out, code := e.run(t, nil, startScript, "-f")
	if code != 0 {
		t.Fatalf("the daemon must start in userspace: exit %d: %s", code, out)
	}
	mustContain(t, "daemon", e.logged(t), "rtpengine -f --table=-1")
}

func TestEveryRootCommandHasATimeout(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	if _, code := e.run(t, nil, forwardingScript, "start"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if _, code := e.run(t, nil, forwardingScript, "make-rules"); code != 0 {
		t.Fatalf("make-rules: exit %d", code)
	}
	// the fake timeout logs "timeout N" and then runs the command, so the command's line comes right after the wrapper's line
	lines := strings.Split(strings.TrimSpace(e.logged(t)), "\n")
	for _, call := range []string{"modprobe nft_rtpengine", "rmmod nft_rtpengine", stopRules, startRules} {
		found := false
		for i, line := range lines {
			if strings.HasPrefix(line, call) {
				found = true
				if i == 0 || !strings.HasPrefix(lines[i-1], "timeout ") {
					t.Errorf("%q does not run under a timeout:\n%s", call, e.logged(t))
				}
			}
		}
		if !found {
			t.Errorf("no %q in the log:\n%s", call, e.logged(t))
		}
	}
}

func TestTheScriptsHaveFixedPathsAndNoEnvironmentOverrides(t *testing.T) {
	for _, name := range []string{forwardingScript, startScript} {
		b, err := os.ReadFile(name) //nolint:gosec // G304: the package's own scripts
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if strings.Contains(s, "${RTPENGINE_") {
			t.Errorf("%s reads its paths from the environment: the unit's environment file would change them", name)
		}
		mustContain(t, name+" PATH", s, "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	}
	f, _ := os.ReadFile(forwardingScript)
	for _, p := range []string{"/usr/sbin/modprobe", "/usr/sbin/rmmod", "/usr/sbin/nft", "/usr/bin/timeout", "/usr/bin/id", "/usr/bin/logger", "/usr/bin/rtpengine", "/run/rtpengine-forwarding", "/sys/module/nft_rtpengine", "/proc/rtpengine"} {
		mustContain(t, forwardingScript, string(f), p)
	}
}

func TestTheDropInsHoldOnlyCapSysNice(t *testing.T) {
	b, err := os.ReadFile("rtpengine-hardening.conf")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// the daemon runs without CAP_NET_ADMIN: the root forwarding unit makes the nftables rules, and the daemon only opens the module's files
	mustContain(t, "hardening", s, "AmbientCapabilities=CAP_SYS_NICE")
	mustContain(t, "hardening", s, "CapabilityBoundingSet=CAP_SYS_NICE")
	for _, line := range strings.Split(s, "\n") {
		if (strings.HasPrefix(line, "AmbientCapabilities=") || strings.HasPrefix(line, "CapabilityBoundingSet=")) && strings.Contains(line, "NET_ADMIN") {
			t.Errorf("the daemon must not hold CAP_NET_ADMIN: %q", line)
		}
	}
	mustContain(t, "hardening", s, "AF_NETLINK")

	f, err := os.ReadFile("rtpengine-forwarding.conf")
	if err != nil {
		t.Fatal(err)
	}
	fs := string(f)
	mustContain(t, "forwarding drop-in", fs, "Wants=rtpengine-forwarding.service")
	mustContain(t, "forwarding drop-in", fs, "After=rtpengine-forwarding.service")
	mustContain(t, "forwarding drop-in", fs, "ExecStart=\nExecStart=/usr/libexec/rtpengine/start ")
	mustContain(t, "forwarding drop-in", fs, "ExecStopPost=+/usr/libexec/rtpengine/forwarding fallback")
	// the rules: removed before the daemon starts (its table delete must succeed), made once it is ready
	mustContain(t, "forwarding drop-in", fs, "ExecStartPre=-+/usr/libexec/rtpengine/forwarding clear-rules")
	mustContain(t, "forwarding drop-in", fs, "ExecStartPost=+/usr/libexec/rtpengine/forwarding make-rules")
	// the rules go before the daemon exits too: its exit deletes its table, which the rules would refuse (EBUSY), and each refused delete
	// leaks a module reference that only a boot clears. systemd has no ExecStopPre=, so the stop replaces the SIGTERM with this command.
	mustContain(t, "forwarding drop-in", fs, "ExecStop=+/usr/libexec/rtpengine/forwarding clear-rules")
	// the leading "-" makes a failed or timed-out clear not fail the unit: the start then goes on, in userspace
	mustContain(t, "forwarding drop-in", fs, "ExecStartPre=-+/usr/libexec/rtpengine/forwarding clear-rules")
	mustContain(t, "forwarding drop-in", fs, "TimeoutStartSec=60")
	mustContain(t, "forwarding drop-in", fs, "TimeoutStopSec=60")
	for _, line := range strings.Split(fs, "\n") {
		if strings.HasPrefix(line, "ExecStopPre=") {
			t.Errorf("systemd has no ExecStopPre=: the directive is ignored: %q", line)
		}
	}
}

func TestTheForwardingUnitLoadsTheModuleAndDoesNotBlockCalls(t *testing.T) {
	b, err := os.ReadFile("rtpengine-forwarding.service")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	mustContain(t, "unit", s, "Before=rtpengine.service")
	mustContain(t, "unit", s, "PartOf=rtpengine.service")
	mustContain(t, "unit", s, "Type=oneshot")
	mustContain(t, "unit", s, "RemainAfterExit=yes")
	mustContain(t, "unit", s, "RuntimeDirectory=rtpengine-forwarding")
	// the unit is restarted with the relay (PartOf): without this, systemd removes the state file of a userspace decision at that stop, and
	// the next start would return to kernel mode after a crash. A boot clears /run, so the decision still ends with a boot.
	mustContain(t, "unit", s, "RuntimeDirectoryPreserve=yes")
	mustContain(t, "unit", s, "ExecStart=/usr/libexec/rtpengine/forwarding start")
	// the unit loads and unloads the module and makes the nftables rules: CAP_SYS_MODULE and CAP_NET_ADMIN, nothing else
	// the control file of the module is group-writable by the daemon's group: the root step joins that group, and needs no capability for it
	mustContain(t, "unit", s, "CapabilityBoundingSet=CAP_SYS_MODULE CAP_NET_ADMIN")
	// the control files are group-writable by the daemon's group: the group grants the write, not a capability
	mustContain(t, "unit", s, "SupplementaryGroups=ngcp-rtpengine")
	mustContain(t, "unit", s, "SystemCallFilter=@system-service @module")
	mustContain(t, "unit", s, "TimeoutStartSec=30")
	for _, bad := range []string{"ProtectKernelModules=yes", "ProtectKernelModules=true"} {
		if strings.Contains(s, bad) {
			t.Errorf("the unit cannot load the module with %q", bad)
		}
	}
}

func TestTheSpecInstallsTheForwardingFilesAndNeedsItsTools(t *testing.T) {
	b, err := os.ReadFile("rtpengine.spec")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"forwarding.sh", "start.sh", "rtpengine-forwarding.service", "rtpengine-forwarding.conf",
		"%{_libexecdir}/%{binname}/forwarding", "%{_libexecdir}/%{binname}/start",
		"%package kmod-src", "%{_usrsrc}/%{name}-kmod-%{version}",
		"Requires:       kmod", "Requires:       nftables",
	} {
		mustContain(t, "spec", s, want)
	}
}

func TestTheApplianceBuildPinsKernelDevelToTheKernelCore(t *testing.T) {
	b, err := os.ReadFile("../appliance/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// the kmod stage installs the set appliance-kmod of packaging/rpms.list from the snapshot, which holds ONE kernel version (a hygiene test checks that
	// kernel-core and kernel-devel are the same in packaging/rpms.lock); the stage then refuses a kernel-devel that is not the kernel-core's
	mustContain(t, "kmod stage", s, "install.sh appliance-kmod")
	mustContain(t, "kmod stage", s, "test \"${kver}\" = \"${kv}\"")
	l, err := os.ReadFile("../rpms.list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nappliance-kmod kernel-core\n", "\nappliance-kmod kernel-devel\n"} {
		mustContain(t, "rpms.list", string(l), want)
	}
}

func TestTheRepositoryIgnoresKernelModulesAndHasNoBuiltOne(t *testing.T) {
	b, err := os.ReadFile("../../.gitignore")
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, ".gitignore", string(b), "*.ko\n")
	matches, err := filepath.Glob("../appliance/*.ko")
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Errorf("a built module must not sit in the repository: %v", matches)
	}
}

// Every run has one deadline: each command gets what is left of it, so no run can hold its unit past the unit's timeout. With a clock that
// moves 3 seconds per call, the clear-rules run of 8 seconds cannot give any command more than 8 seconds, and it ends.
func TestAFileDeadlineBoundsEveryRun(t *testing.T) {
	e := newForwardingEnv(t)
	e.loadModule(t)
	e.writeStatus(t, 4, 0)
	out, code := e.run(t, []string{"FAKE_CHAIN_RC=0", "FAKE_CLOCK_STEP=3"}, forwardingScript, "clear-rules")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	n := 0
	for _, line := range strings.Split(e.logged(t), "\n") {
		if !strings.HasPrefix(line, "timeout ") {
			continue
		}
		n++
		secs, err := strconv.Atoi(strings.TrimPrefix(line, "timeout "))
		if err != nil || secs < 1 || secs > 8 {
			t.Errorf("a command got %q seconds: the run has 8 in all", line)
		}
	}
	if n == 0 {
		t.Fatalf("no command ran under the deadline:\n%s", e.logged(t))
	}
}

// The daemon prints an endpoint it cannot parse, cut at the "@" of PASSWORD@IP:PORT/DB, which is the password: the package carries a patch
// that names the option and not the value, and the package is built with it.
func TestThePackagePatchesTheRedisEndpointMessage(t *testing.T) {
	const patch = "rtpengine-mr26.3.1.5-redis-endpoint-log.patch"
	p, err := os.ReadFile(patch)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(p), "\n-\t\t\tdie(\"Invalid Redis endpoint [IP:PORT/INT] '%s'")+strings.Count(string(p), "\n-\t\t\t\tdie(\"Invalid Redis endpoint [IP:PORT/INT] '%s'") != 3 {
		t.Error("the patch does not take the value out of the three messages")
	}
	if strings.Contains(strings.ReplaceAll(string(p), "\n-", "\n"), "+\t\t\tdie(\"Invalid Redis endpoint [IP:PORT/INT] '%s'") {
		t.Error("the patch still prints the value")
	}
	for file, want := range map[string]string{
		"rtpengine.spec": "Patch1:         " + patch,
		"Containerfile":  "COPY rtpengine/" + patch + " /root/rpmbuild/SOURCES/",
		"rpm-current.sh": patch,
	} {
		b, err := os.ReadFile(file) //nolint:gosec // fixed names of this directory
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s does not mention the patch (%q)", file, want)
		}
	}
	spec, _ := os.ReadFile("rtpengine.spec")
	if !strings.Contains(string(spec), "Release:        10%{?dist}") {
		t.Error("the release was not raised: a package with the patch must not have the version of one without it")
	}
}

// "active" writes every session to the peer's database under the lock that every offer and answer needs: the package carries the patch that leaves the lock free
// between two writes (internal/relay, TestOffersGoOnWhileEverySessionIsWrittenToThePeer).
func TestThePackageLetsCallsInWhileEverySessionIsWritten(t *testing.T) {
	const patch = "rtpengine-mr26.3.1.5-active-lets-calls-in.patch"
	for file, want := range map[string]string{
		patch:            "+\t\tif (!foreign && rtpe_redis_write)\n+\t\t\tusleep(50);",
		"rtpengine.spec": "Patch6:         " + patch,
		"Containerfile":  "COPY rtpengine/" + patch + " /root/rpmbuild/SOURCES/",
		"rpm-current.sh": patch,
	} {
		b, err := os.ReadFile(file) //nolint:gosec // fixed names of this directory
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s does not hold %q", file, want)
		}
	}
}
