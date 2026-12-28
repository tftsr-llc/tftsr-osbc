// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-upgrade upgrades this SBC from a mounted ISO (docs/UPGRADE.md); the SBC never fetches software.
//
//	osbc-upgrade verify  -iso DIR [-keys DIR]                            checks the medium and says whether it may upgrade this host; changes nothing
//	osbc-upgrade apply   -iso DIR [-keys DIR] [-state-dir DIR] [-drain-wait 10m] [-drop-calls] [-force [-accept PHRASE] [-by NAME] [-from ADDRESS]]   (root)
//	             -force: go on although it is not known whether the media relay carries audio; the risks are shown and their phrase is typed or given with -accept
//	             -test-medium with either: take a test medium on a host that runs a release
//	osbc-upgrade recover [-keys DIR] [-state-dir DIR]                    finishes or undoes an upgrade that did not end (root)
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const (
	// DefaultKeys is where the host keeps the keys it trusts: part of the installed image, never fetched.
	DefaultKeys = "/etc/osbc/upgrade-keys"
	// DefaultStateDir holds the kept release, the staged copy, the saved configuration and the journal.
	DefaultStateDir = "/var/lib/osbc-upgrade"
	defaultConfig   = "/var/lib/osbc/config"
	maxDrainWait    = 24 * time.Hour
)

// programs are the only programs this tool runs, by absolute path: nothing is found through PATH.
var programs = map[string]string{
	"rpm": "/usr/bin/rpm", "env": "/usr/bin/env", "dnf": "/usr/bin/dnf", "systemctl": "/usr/bin/systemctl",
	"kamcmd": "/usr/sbin/kamcmd", "kamailio": "/usr/sbin/kamailio", "osbc-apply": "/usr/sbin/osbc-apply", "osbc-settle": "/usr/libexec/osbc-settle",
}

// host is what this run knows of the host.
type host struct {
	version string
	test    bool // it runs a test release
	arch    string
	euid    int
	// newEnv makes the environment of an upgrade on this host.
	newEnv func(stateDir string, drainWait time.Duration, dropCalls, force bool) upgrade.Env
	stdin  io.Reader       // where the phrase of a forced upgrade is typed
	who    func() []string // who asked and from where, for the record of a forced upgrade
}

func thisHost() host {
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	return host{version: buildinfo.Version, test: buildinfo.TestRelease == "1", arch: arch, euid: os.Geteuid(), newEnv: realEnv, stdin: os.Stdin, who: asker}
}

// asker is the person behind this run, as far as the environment says: sudo and the console give the name, sshd the address.
func asker() []string {
	by, from := os.Getenv("SUDO_USER"), "unknown"
	if by == "" {
		by = "uid " + strconv.Itoa(os.Getuid())
	}
	if f := strings.Fields(os.Getenv("SSH_CONNECTION")); len(f) > 0 {
		from = f[0]
	}
	if v := os.Getenv("OSBC_SOURCE"); v != "" { // the console says where its login came from
		from = v
	}
	return []string{"by=" + by, "from=" + from}
}

func realEnv(stateDir string, drainWait time.Duration, dropCalls, force bool) upgrade.Env {
	journal := journalTo("/dev/log")
	if isJournal(os.Stdout, os.Getenv("JOURNAL_STREAM")) {
		journal = nil // the recovery and repair units: what is printed is in the journal already
	}
	return newEnv(options{
		Root: "/", StageRoot: stateDir, ConfigDir: defaultConfig, DrainWait: drainWait, DropCalls: dropCalls, Force: force,
		Run: upgrade.ExecRun(programs, os.Stderr), RunInput: upgrade.ExecRunInput(programs, os.Stderr), RPC: binrpc.Socket(strings.TrimPrefix(sigstatus.ControlSocket, "unix:"), 5*time.Second),
		HAOwner: haOwner, Now: time.Now, Sleep: time.Sleep, Out: os.Stdout, Journal: journal,
	})
}

// haOwner is the user id of the HA service (its status file is believed only when that user wrote it).
func haOwner() (int, error) {
	u, err := user.Lookup("osbc-ha")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, thisHost())) }

func run(args []string, stdout, stderr io.Writer, h host) int {
	usage := func() int {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-upgrade verify -iso DIR [-keys DIR] [-test-medium] | apply -iso DIR [-keys DIR] [-state-dir DIR] [-drain-wait 10m] [-drop-calls] [-force [-accept PHRASE] [-by NAME] [-from ADDRESS]] [-test-medium] | recover [-keys DIR] [-state-dir DIR] | repair [-keys DIR] [-state-dir DIR]")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	verb := args[0]
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var iso, keyDir, stateDir string
	var wait time.Duration
	var drop, wantTest, force bool
	var accept, by, from string
	keys := fs.String("keys", DefaultKeys, "the folder of the public keys this host trusts")
	switch verb {
	case "verify":
		fs.StringVar(&iso, "iso", "", "the mounted medium")
	case "apply":
		fs.StringVar(&iso, "iso", "", "the mounted medium")
		fs.StringVar(&stateDir, "state-dir", DefaultStateDir, "the state folder")
		fs.DurationVar(&wait, "drain-wait", 10*time.Minute, "how long to wait for calls to end")
		fs.BoolVar(&drop, "drop-calls", false, "end the calls that are left when the wait is over (without it the upgrade stops)")
		fs.BoolVar(&force, "force", false, "go on although it is not known whether the media relay carries audio, once the risks are accepted")
		fs.StringVar(&accept, "accept", "", "the phrase that accepts the risks of -force (without it the phrase is asked for)")
		fs.StringVar(&by, "by", "", "for the record of -force: who accepted the risks (the helper of the web interface says it)")
		fs.StringVar(&from, "from", "", "for the record of -force: the address they came from")
	case "recover", "repair":
		fs.StringVar(&stateDir, "state-dir", DefaultStateDir, "the state folder")
	default:
		return usage()
	}
	if verb == "verify" || verb == "apply" {
		fs.BoolVar(&wantTest, "test-medium", false, "take a test medium on a host that runs a release: it can carry the keys of development")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || (verb != "recover" && verb != "repair" && iso == "") || wait < 0 || wait > maxDrainWait || (accept+by+from != "" && !force) {
		return usage()
	}
	keyDir = *keys
	if verb != "verify" && h.euid != 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", verb, "is run as root")
		return 1
	}
	trusted, problems := upgrade.LoadKeys(keyDir)
	for _, p := range problems {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", p)
	}
	// the kept release is known by what it was accepted with, also when no key is left: a host that has to come back is not kept from it
	if len(trusted) == 0 && verb != "repair" && verb != "recover" {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade: no key this host trusts was found: nothing can be verified")
		return 1
	}
	switch verb {
	case "apply":
		if force && !h.accepted(accept, stdout) {
			_, _ = fmt.Fprintln(stderr, "osbc-upgrade: the risks of a forced upgrade were not accepted: nothing was changed")
			return 1
		}
		goOnAlone()
		env := h.applyEnv(stateDir, wait, drop, force, wantTest)
		if force {
			env.Audit("upgrade-forced-accepted", h.record(by, from)...)
			defer func() {
				_, _ = fmt.Fprintln(stdout, "this was a forced upgrade: check that the SBC and its audio work (make a test call)")
			}()
		}
		if err := upgrade.Apply(iso, trusted, h.version, h.arch, env); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
			if errors.Is(err, upgrade.ErrAudioSeen) {
				_, _ = fmt.Fprintln(stderr, seenHint)
			}
			if !force && errors.Is(err, upgrade.ErrRelayUnknown) {
				_, _ = fmt.Fprintln(stderr, forceHint)
			}
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "the upgrade is done and the node takes calls again")
		return 0
	case "repair": // run by the unit that Rescue puts in place, at the boot after a power loss
		goOnAlone()
		env := h.newEnv(stateDir, 0, false, false)
		again, err := upgrade.Repair(trusted, env)
		if err != nil {
			markDamaged("/")
		}
		if err == nil && again {
			_, _ = fmt.Fprintln(stdout, "the packages are repaired, the host starts again")
			_, err = env.Run("systemctl", "--no-block", "reboot")
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
			return 1
		}
		return 0
	case "recover":
		goOnAlone()
		err := upgrade.Recover(trusted, h.newEnv(stateDir, 0, false, false))
		if errors.Is(err, upgrade.ErrOnlyStarted) {
			_, _ = fmt.Fprintln(stdout, "osbc-upgrade:", err)
			return 0
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "the unfinished upgrade is recovered and the node takes calls again")
		return 0
	}
	m, err := upgrade.Open(iso, trusted)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
		return 1
	}
	if m.Test {
		if !takesTest(h.test, wantTest) {
			_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", upgrade.ErrTestMedium)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, upgrade.TestMark+": it can carry the keys of development and is not for an SBC in service")
	}
	if err := upgrade.CheckApplicable(m, h.version, h.arch); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "the medium is signed, its %d packages are as the manifest says, and it upgrades this host from %s to %s\n", len(m.Files), h.version, m.Version)
	return 0
}

// forceHint is added to the refusal of an upgrade that only a forced one gets past.
const forceHint = `A forced upgrade goes on without knowing whether the media relay carries audio. It can cut audio, 911 calls included.
You are shown the risks and must accept them by typing a phrase. To choose it:
  console:       upgrade apply usb anyway   (an uploaded release: upgrade apply upload anyway)
  web interface: page Upgrade, box "Forced upgrade"
  root shell:    osbc-upgrade apply -iso DIR -force`

// seenHint is added to the refusal of an upgrade for sessions that had audio and were not heard of again.
const seenHint = `Nothing was changed. Those sessions are waited for, also by a forced upgrade.
A new forced upgrade does not know of those sessions: if the media relay still says nothing then, it goes on
and can cut their audio, 911 calls included. A session not marked 911 can be of a 911 call too.`

// record is who asked and from where: what the caller of this program said, else what the environment says.
func (h host) record(by, from string) []string {
	var out []string
	if h.who != nil {
		out = h.who()
	}
	for i, v := range []string{by, from} {
		if v == "" {
			continue
		}
		key := []string{"by=", "from="}[i]
		out = slices.DeleteFunc(out, func(s string) bool { return strings.HasPrefix(s, key) })
		out = slices.Insert(out, min(i, len(out)), key+v)
	}
	return out
}

// accepted shows the risks of a forced upgrade and says whether their phrase was given, or typed when it was not.
func (h host) accepted(given string, stdout io.Writer) bool {
	_, _ = fmt.Fprintln(stdout, upgrade.ForceRisks())
	if given == "" && h.stdin != nil {
		_, _ = fmt.Fprint(stdout, "Phrase: ")
		given, _ = bufio.NewReader(io.LimitReader(h.stdin, 200)).ReadString('\n') // no line ending, or no input: what there is must still be the phrase
		given = strings.TrimSpace(given)
		_, _ = fmt.Fprintln(stdout)
	}
	return given == upgrade.ForcePhrase
}

func (h host) applyEnv(stateDir string, wait time.Duration, drop, force, wantTest bool) upgrade.Env {
	env := h.newEnv(stateDir, wait, drop, force)
	env.TakeTest = takesTest(h.test, wantTest)
	return env
}

// takesTest says whether a test medium may be installed: on a host that runs a test release already, or when a person asked for it.
func takesTest(host, asked bool) bool { return host || asked }

// goOnAlone keeps an upgrade going when whoever started it is gone: a dropped terminal, or a reader of the output that ended (the helper of the web interface, when its
// service is stopped). A program that writes to a pipe nobody reads is killed otherwise, and the node would stay quiesced.
func goOnAlone() { signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE) }
