// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

const (
	rootLabel = "osbc-root" // the label the image looks for: the installed system looks for the id of its own file system
	adminUser = "osbcadmin"
	// FirstBootConfig is the first configuration, for the service that applies it when the new system starts for the first time.
	FirstBootConfig = "/var/lib/osbc-firstboot/config.json"
)

// Env is what the installation does to the machine; the tests put their own in place.
type Env struct {
	Source string // the file system of the image, mounted read-only
	Target string // where the new root file system is mounted
	ESP    string // where the EFI partition is mounted
	// Run runs a program with stdin as its input. A secret goes through stdin only: an argument can be read by every process.
	Run func(ctx context.Context, stdin string, argv ...string) error
	// Chown gives a file below Target to a user and group of the new system ("osbc:osbc").
	Chown   func(path, owner string) error
	NewUUID func() (string, error)
	// CheckMedium finds a damaged or unsigned medium before anything is erased, and KeepRelease puts the signed packages of this release into the new
	// system, for the way back of its first upgrade. Nil does nothing.
	CheckMedium func() error
	// CheckDisk says that the disk is still the one that was chosen, right before it is erased.
	CheckDisk func(d Disk) error
	// StillDisk says that the name of the disk still belongs to it, whatever is on it by now: a failed installation clears no other disk.
	StillDisk   func(d Disk) error
	KeepRelease func(root string) error
}

// partition is the name of partition n of a disk: a disk whose name ends in a digit has a p before the number.
func partition(disk string, n int) string {
	if c := disk[len(disk)-1]; c >= '0' && c <= '9' {
		return disk + "p" + strconv.Itoa(n)
	}
	return disk + strconv.Itoa(n)
}

// layout is a GPT disk that boots on BIOS (the first partition holds GRUB) and on UEFI (the second).
const layout = `label: gpt
size=1MiB, type=21686148-6449-6E6F-744E-656564454649, name="bios"
size=256MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="efi"
type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, name="root"
`

// Install erases the disk of the answers and puts the system on it. say is told each step (nil: nobody). On a failure what was mounted is unmounted again; the
// disk was erased, and the operator can start over.
func Install(ctx context.Context, e Env, a Answers, say func(string)) (err error) {
	if say == nil {
		say = func(string) {}
	}
	conf, err := a.Config() // before anything is erased
	if err != nil {
		return err
	}
	if _, err := hostnet.Keyfiles(conf.NetworkLinks()); err != nil {
		return err
	}
	id, err := e.NewUUID()
	if err != nil {
		return err
	}
	run := func(argv ...string) error { return e.Run(ctx, "", argv...) }
	var mounts []string
	mount := func(on string, argv ...string) error {
		if err := run(append(append([]string{"mount"}, argv...), on)...); err != nil {
			return err
		}
		mounts = append(mounts, on)
		return nil
	}
	unmount := func(keep int) (err error) { // also when ctx is over
		for len(mounts) > keep {
			on := mounts[len(mounts)-1]
			mounts = mounts[:len(mounts)-1]
			if uerr := e.Run(context.WithoutCancel(ctx), "", "umount", on); uerr != nil && err == nil {
				err = fmt.Errorf("the new system cannot be unmounted: %w", uerr)
			}
		}
		return err
	}
	disk := a.Disk.Path
	erased := false
	// a disk with half a system must not start: without its partition table no firmware finds anything on it. Never with --force: wipefs then refuses a disk
	// that is in use.
	clearDisk := func() error {
		if e.StillDisk != nil {
			if err := e.StillDisk(a.Disk); err != nil {
				return err
			}
		}
		return e.Run(context.WithoutCancel(ctx), "", "wipefs", "--all", disk)
	}
	defer func() {
		uerr := unmount(0)
		if err == nil {
			err = uerr
		}
		if err == nil || !erased {
			return
		}
		cerr := uerr
		if cerr == nil {
			cerr = clearDisk()
		}
		if cerr != nil {
			err = fmt.Errorf("HALF A SYSTEM IS LEFT on the disk that was chosen and it may start, erase it: %w (it could not be cleared: %w)", err, cerr)
		}
	}()

	esp, root := partition(disk, 2), partition(disk, 3)
	inside := func(stdin string, argv ...string) error {
		return e.Run(ctx, stdin, append([]string{"chroot", e.Target}, argv...)...)
	}
	label := func(below string) error {
		return run("setfiles", "-r", e.Target, filepath.Join(e.Target, "etc/selinux/targeted/contexts/files/file_contexts"), filepath.Join(e.Target, below))
	}
	// A disk that cannot write says so after the program that wrote has ended, and neither cp nor a sync of everything hears it: the kernel tells the sync of
	// the file system, or of the disk, it happened on.
	written := func() error {
		for _, on := range []string{e.Target, e.ESP} {
			if err := run("sync", "--file-system", on); err != nil {
				return fmt.Errorf("the disk did not write everything: %w", err)
			}
		}
		if err := run("sync", disk, partition(disk, 1)); err != nil { // what GRUB wrote outside the file systems (the partition has a cache of its own)
			return fmt.Errorf("the disk did not write everything: %w", err)
		}
		return nil
	}
	steps := []struct {
		what string
		do   func() error
	}{
		{"Checking the medium", func() error {
			if e.CheckMedium == nil {
				return nil
			}
			return e.CheckMedium()
		}},
		{"Partitioning " + disk, func() error {
			if e.CheckDisk != nil {
				if err := e.CheckDisk(a.Disk); err != nil {
					return err
				}
			}
			if err := e.Run(ctx, layout, "sfdisk", "--quiet", "--wipe", "always", "--wipe-partitions", "always", disk); err != nil {
				// it refuses a disk that is in use, so nothing is cleared; when it failed while it wrote, the operator must know
				return fmt.Errorf("%w. The partition table may have been changed: check the disk before you use it", err)
			}
			erased = true
			if err := run("udevadm", "wait", "--settle", "--timeout=30", partition(disk, 1), esp, root); err != nil {
				return err
			}
			if e.StillDisk != nil {
				if err := e.StillDisk(a.Disk); err != nil {
					return err
				}
			}
			return run("dd", "if=/dev/zero", "of="+partition(disk, 1), "bs=1M", "count=1", "conv=nocreat,notrunc,fsync", "status=none")
		}},
		{"Making the file systems", func() error {
			if err := run("mkfs.vfat", "-F", "32", "-n", "OSBC-EFI", esp); err != nil {
				return err
			}
			return run("mkfs.xfs", "-q", "-f", "-m", "uuid="+id, "-L", rootLabel, root)
		}},
		{"Copying the system (this takes a few minutes)", func() error {
			for _, d := range []string{e.Target, e.ESP} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					return err
				}
			}
			if err := mount(e.Target, root); err != nil {
				return err
			}
			if err := mount(e.ESP, esp); err != nil {
				return err
			}
			// the boot code of the system that was there: after a power loss it would start what is half copied. Not before the mounts: when a program that wrote
			// to the whole disk closes it, udev has the kernel read the partition table again, and the partitions are gone for a moment. Mounted ones stay.
			if err := run("dd", "if=/dev/zero", "of="+disk, "bs=440", "count=1", "conv=nocreat,notrunc,fsync", "status=none"); err != nil {
				return err
			}
			if err := run("cp", "-a", "--one-file-system", e.Source+"/.", e.Target); err != nil {
				return err
			}
			return written()
		}},
		{"Writing the settings of this node", func() error {
			if err := e.ownDisk(id); err != nil {
				return err
			}
			for _, b := range []string{"/dev", "/proc", "/sys"} {
				if err := mount(filepath.Join(e.Target, b), "--bind", b); err != nil {
					return err
				}
			}
			if err := inside("", "systemd-tmpfiles", "--create", "--prefix=/etc", "--prefix=/var"); err != nil {
				return err
			}
			if err := inside("", "useradd", "--create-home", "--groups", "wheel", "--comment", "OSBC administrator", adminUser); err != nil {
				return err
			}
			if err := e.files(a, conf); err != nil {
				return err
			}
			if e.KeepRelease == nil {
				return nil
			}
			return e.KeepRelease(e.Target)
		}},
		{"Making the administrator", func() error {
			if err := inside(adminUser+":"+a.Password+"\n", "chpasswd"); err != nil {
				return err
			}
			if err := inside("", "runuser", "-u", "osbc", "--", "osbc-audit", "keygen"); err != nil {
				return err
			}
			if err := inside(a.Password+"\n", "runuser", "-u", "osbc", "--", "osbc-api", "user", "create", "-name", a.Admin, "-role", "admin"); err != nil {
				return err
			}
			return inside("", "systemctl", "enable", "osbc-firstboot.service", "osbc-apply.path", "osbc-api.service")
		}},
		{"Labelling the files", func() error {
			if err := unmount(2); err != nil { // the kernel's folders: what is below them on the disk gets its label too
				return err
			}
			if err := label(""); err != nil {
				return err
			}
			return written()
		}},
		// last: a disk that is not finished has nothing that starts
		{"Making the disk bootable", func() error {
			if err := run("grub2-install", "--target=i386-pc", "--boot-directory="+filepath.Join(e.Target, "boot"), disk); err != nil {
				return err
			}
			if err := label("boot"); err != nil { // what GRUB wrote
				return err
			}
			if err := e.bootUEFI(ctx, id); err != nil {
				return err
			}
			return written()
		}},
	}
	for _, s := range steps {
		say(s.what)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.do(); err != nil {
			return fmt.Errorf("%s: %w", strings.ToLower(s.what[:1])+s.what[1:], err)
		}
	}
	return nil
}

// ownDisk makes the new system look for its own file system by its id: another OSBC disk in the machine has the same label.
func (e Env) ownDisk(id string) error {
	for _, f := range []struct {
		path string
		mode os.FileMode
		swap []string // what must be there, and what takes its place
	}{
		{"etc/fstab", 0o644, []string{"LABEL=" + rootLabel, "UUID=" + id}},
		{"boot/grub2/grub.cfg", 0o600, []string{"--label " + rootLabel, "--fs-uuid " + id, "root=LABEL=" + rootLabel, "root=UUID=" + id}},
	} {
		p := filepath.Join(e.Target, f.path)
		b, err := os.ReadFile(p) //nolint:gosec // a fixed path below the target
		if err != nil {
			return err
		}
		s := string(b)
		for i := 0; i < len(f.swap); i += 2 {
			if !strings.Contains(s, f.swap[i]) {
				return fmt.Errorf("/%s of the image is not the one this installer knows", f.path)
			}
			s = strings.ReplaceAll(s, f.swap[i], f.swap[i+1])
		}
		if err := write(p, s, f.mode); err != nil {
			return err
		}
	}
	return nil
}

// bootUEFI makes the EFI partition start the new system.
func (e Env) bootUEFI(ctx context.Context, id string) error {
	// the loader of the image looks for its settings in EFI/rocky, and a machine without a boot entry starts EFI/BOOT/BOOTX64.EFI
	if err := write(filepath.Join(e.ESP, "EFI/rocky/grub.cfg"), "search --no-floppy --fs-uuid "+id+" --set=root\nconfigfile /boot/grub2/grub.cfg\n", 0o644); err != nil {
		return err
	}
	src := filepath.Join(e.Target, "boot/efi/EFI/rocky/grubx64.efi")
	return e.Run(ctx, "", "install", "-D", "-m", "0644", src, filepath.Join(e.ESP, "EFI/BOOT/BOOTX64.EFI"))
}

func write(path, s string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // folders of the new system
		return err
	}
	if err := os.WriteFile(path, []byte(s), mode); err != nil { //nolint:gosec // fixed paths below the target; the names of links are checked by the configuration
		return err
	}
	return os.Chmod(path, mode) // a file that was there keeps its mode, and the umask takes bits away
}

// files writes what makes this node: its name, its network, its web interface and its first configuration.
func (e Env) files(a Answers, conf config.Config) error {
	m := conf.Management()
	if m == nil {
		return errors.New("there is no management link")
	}
	p, err := netip.ParsePrefix(m.Addresses[0])
	if err != nil {
		return err
	}
	crt, key, err := certificate(a.Hostname, p.Addr(), time.Now())
	if err != nil {
		return err
	}
	// the rules of the first configuration are there from the first start: no link is ever up without them, also when that configuration cannot be applied
	rendered, err := render.KamailioWith(conf, license.Free(), render.Runtime{})
	if err != nil {
		return err
	}
	rules, ok := rendered["osbc.nft"]
	if !ok {
		return errors.New("there are no firewall rules for this configuration")
	}
	doc, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return err
	}
	type file struct {
		path, text string
		mode       os.FileMode
		owner      string
	}
	listen := net.JoinHostPort(p.Addr().String(), strconv.Itoa(m.HTTPSPortOrDefault()))
	fs := []file{
		{"/etc/hostname", a.Hostname + "\n", 0o644, ""},
		{"/etc/NetworkManager/conf.d/90-osbc-dns.conf", "# written by the installer: the links of the SBC take no name server from the network\n[global-dns-domain-*]\nservers=" + strings.Join(a.DNS, ",") + "\n", 0o644, ""},
		{"/etc/sudoers.d/90-" + adminUser, adminUser + " ALL=(ALL) NOPASSWD:ALL\n", 0o440, ""},
		// cloud-init is for the virtual machine image: here it would look for a drive and set the name and the network again
		{"/etc/cloud/cloud-init.disabled", "", 0o644, ""},
		{"/etc/osbc-api/api.crt", crt, 0o644, "osbc:osbc"},
		{"/etc/osbc-api/api.key", key, 0o600, "osbc:osbc"},
		{"/etc/osbc-api/osbc-api.conf", "OSBC_API_ARGS=-listen " + listen + " -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow " + strings.Join(m.AllowedSources, ",") + "\n", 0o640, "root:osbc"},
		{render.FirewallPath, rules, 0o600, ""},
		{FirstBootConfig, string(doc) + "\n", 0o600, "osbc:osbc"},
	}
	if err := hostnet.NewManager(e.Target, filepath.Join(e.Target, hostnet.DefaultStateDir)).WriteFirst(conf.NetworkLinks()); err != nil {
		return err
	}
	if a.SSHKey != "" {
		fs = append(fs, file{"/home/" + adminUser + "/.ssh/authorized_keys", a.SSHKey + "\n", 0o600, adminUser + ":" + adminUser})
	}
	for _, f := range fs {
		t := filepath.Join(e.Target, f.path)
		if err := write(t, f.text, f.mode); err != nil {
			return err
		}
		if f.owner != "" {
			if err := e.Chown(t, f.owner); err != nil {
				return err
			}
		}
	}
	if a.SSHKey != "" {
		d := filepath.Join(e.Target, "home", adminUser, ".ssh")
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // a folder
			return err
		}
		if err := e.Chown(d, adminUser+":"+adminUser); err != nil {
			return err
		}
	}
	// the service user takes the first configuration away when it is live
	d := filepath.Join(e.Target, filepath.Dir(FirstBootConfig))
	if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // a folder
		return err
	}
	return e.Chown(d, "osbc:osbc")
}

// certificate makes the web interface's first certificate, signed by itself, for the name and the address of the node: the operator replaces it.
func certificate(host string, addr netip.Addr, now time.Time) (crt, key string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	// from a day ago: the clock of a new machine may be behind until it has asked a time server
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(2, 0, 0),
		DNSNames: []string{host}, IPAddresses: []net.IP{addr.AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		return "", "", err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})), nil
}
