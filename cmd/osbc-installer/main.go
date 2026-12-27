// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-installer runs on the console of the live system of the ISO (packaging/iso) and installs the SBC on a disk (docs/INSTALL.md).
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cli"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const (
	medium  = "/run/osbc/medium"
	source  = "/run/osbc/image"
	target  = "/run/osbc/target"
	esp     = "/run/osbc/esp"
	keyDir  = "/etc/osbc/upgrade-keys"
	sumFile = "images/SHA256SUMS"
	sysNet  = "/sys/class/net"
	lock    = "/run/osbc-installer.lock"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		_, _ = fmt.Println("osbc-installer", buildinfo.Version)
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "check" { // the build of the ISO checks the medium as the installer will
		if err := checkMedium(os.Args[2], os.Args[3]); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "osbc-installer:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 6 && os.Args[1] == "keep" { // the build of the qcow2 disk (packaging/appliance/build.sh), which no installer ever runs on
		if err := keepForDisk(os.Args[2], os.Args[3], os.Args[4], os.Args[5]); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "osbc-installer:", err)
			os.Exit(1)
		}
		return
	}
	if err := start(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "osbc-installer:", err)
		os.Exit(1)
	}
}

func start() error {
	if len(os.Args) != 1 {
		return errors.New("it takes no arguments: it is started by the ISO")
	}
	// not on an SBC that is in service: only the live system of the ISO has the image mounted here
	if fi, err := os.Stat(filepath.Join(source, "usr/sbin/osbc-api")); os.Geteuid() != 0 || err != nil || !fi.Mode().IsRegular() {
		return errors.New("this program runs as root in the live system of the installer ISO only")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	c := installer.NewConsole(os.Stdin, os.Stdout)
	if cli.IsTerminal(os.Stdin) {
		signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP) // a Ctrl-C while the disk is written would leave half a system
		c.AtTerminal(os.Stdin)
	}
	lsblk := func() ([]byte, error) { // also when the installation is being stopped: the disk is cleared then
		var out bytes.Buffer
		err := command(context.WithoutCancel(ctx), "", &out, installer.LsblkArgs...)
		return out.Bytes(), err
	}
	return installer.Session{
		Console: c, Version: buildinfo.Version, Key: keyIDs(), Test: testMark(medium), Claim: claim,
		Find: func() (installer.Host, error) {
			installer.PortsUp(sysNet, "/proc/sys/net/ipv6/conf", func(n string) error { return command(ctx, "", nil, "ip", "link", "set", "dev", n, "up") }, func() { time.Sleep(time.Second) })
			b, err := lsblk()
			if err != nil {
				return installer.Host{}, err
			}
			return installer.FindHost(b, sysNet)
		},
		End: func(how string) error { return command(context.WithoutCancel(ctx), "", nil, "systemctl", how) },
		Env: installer.Env{
			Source: source, Target: target, ESP: esp, NewUUID: newUUID,
			Run: func(ctx context.Context, stdin string, argv ...string) error {
				return command(ctx, stdin, nil, argv...)
			},
			Chown: func(path, owner string) error { // the names are those of the new system
				return command(ctx, "", nil, "chroot", target, "chown", "-h", owner, strings.TrimPrefix(path, target))
			},
			CheckMedium: func() error { return checkMedium(medium, keyDir) },
			CheckDisk: func(d installer.Disk) error {
				b, err := lsblk()
				if err != nil {
					return err
				}
				return installer.SameDisk(b, d)
			},
			StillDisk: func(d installer.Disk) error {
				b, err := lsblk()
				if err != nil {
					return err
				}
				return installer.StillDisk(b, d)
			},
			KeepRelease: func(root string) error { return keepRelease(medium, keyDir, root) },
		},
	}.Go(ctx)
}

// testMark says whether the medium calls itself a test medium. It is read before anything is verified, for the first screen only: the packages are checked later.
func testMark(medium string) bool {
	b, err := upgrade.ReadPlain(filepath.Join(medium, upgrade.ManifestFile), upgrade.MaxManifest)
	if err != nil {
		return buildinfo.TestRelease == "1"
	}
	m, err := upgrade.ParseManifest(b)
	return err == nil && m.Test || buildinfo.TestRelease == "1"
}

func keyIDs() string {
	keys, _ := upgrade.LoadKeys(keyDir)
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, upgrade.KeyID(k))
	}
	return strings.Join(ids, ", ")
}

// claim is held until the process ends: nobody closes the descriptor.
func claim() (bool, error) {
	fd, err := syscall.Open(lock, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return false, fmt.Errorf("the lock of the installation: %w", err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		return false, nil //nolint:nilerr // another console has it
	}
	return true, nil
}

// command runs a program without a shell; its error carries the end of what the program said.
func command(ctx context.Context, stdin string, stdout io.Writer, argv ...string) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // the programs of the installation, with arguments that were checked
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = 5 * time.Second
	said := &tail{}
	cmd.Stdout, cmd.Stderr = said, said
	if stdout != nil {
		cmd.Stdout = stdout
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", argv[0], err, strings.TrimSpace(string(said.b)))
	}
	return nil
}

// tail keeps the last bytes of what a program said.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b) - 200; n > 0 {
		t.b = append([]byte(nil), t.b[n:]...)
	}
	return len(p), nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// checkMedium reads the whole medium once: the images against their sums (a damaged disc or stick), the packages against the signed manifest.
func checkMedium(medium, keyDir string) error {
	keys, problems := upgrade.LoadKeys(keyDir)
	if len(keys) == 0 {
		return errors.Join(append([]error{errors.New("the medium has no public key of the releases")}, problems...)...)
	}
	m, err := upgrade.Open(medium, keys)
	if err != nil {
		return err
	}
	if err := upgrade.CheckTree(medium, m); err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(medium, sumFile)) //nolint:gosec // a fixed path on the medium
	if err != nil {
		return errors.New("the medium has no sums of its images")
	}
	defer func() { _ = f.Close() }()
	left := map[string]bool{"root.sqfs": true, "installer.sqfs": true}
	for sc := bufio.NewScanner(f); sc.Scan(); {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok || !left[name] {
			return errors.New("the sums of the images cannot be read")
		}
		got, err := hash(filepath.Join(medium, "images", name))
		if err != nil || got != sum {
			return fmt.Errorf("the medium is damaged: %s is not what it was when the medium was made", name)
		}
		delete(left, name)
	}
	if len(left) != 0 {
		return errors.New("the medium does not have the sums of all its images")
	}
	return nil
}

func hash(p string) (string, error) {
	f, err := os.Open(p) //nolint:gosec // below the medium
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// keepForDisk is keepRelease for a disk that is built and not installed. kind says whether the disk is one of a release, which never keeps a test medium, or of a
// test build. What was kept is then opened with the keys of the disk, as its first upgrade will.
func keepForDisk(kind, medium, keyDir, root string) error {
	if kind != "release" && kind != "test" {
		return fmt.Errorf("a disk is of a release or of a test build, not %q", kind)
	}
	if err := keepRelease(medium, keyDir, root); err != nil {
		return err
	}
	prev := filepath.Join(root, "var/lib/osbc-upgrade/previous")
	keys, _ := upgrade.LoadKeys(filepath.Join(root, "etc/osbc/upgrade-keys"))
	m, err := upgrade.Open(prev, keys)
	if err == nil && m.Test && kind == "release" {
		err = errors.New("the medium is a test medium, and the disk is one of a release")
	}
	if err != nil {
		return errors.Join(err, os.RemoveAll(prev)) //nolint:gosec // a fixed folder below the tree the build of the disk names, run by that build as root
	}
	return nil
}

// keepRelease puts the signed packages where the first upgrade looks for the way back, and the public keys where the new system looks for them.
func keepRelease(medium, keyDir, root string) error {
	keys, _ := upgrade.LoadKeys(keyDir)
	if _, err := upgrade.Stage(medium, keys, filepath.Join(root, "var/lib/osbc-upgrade/previous")); err != nil {
		return err
	}
	pubs, err := filepath.Glob(filepath.Join(keyDir, "*.pub"))
	if err != nil {
		return err
	}
	for _, p := range pubs {
		b, err := os.ReadFile(p) //nolint:gosec // the key folder of the live system
		if err != nil {
			return err
		}
		to := filepath.Join(root, "etc/osbc/upgrade-keys", filepath.Base(p))
		if err := os.WriteFile(to, b, 0o644); err != nil { //nolint:gosec // a public key
			return err
		}
	}
	return nil
}
