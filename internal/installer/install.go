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
	defer func() {
		for i := len(mounts) - 1; i >= 0; i-- { // also when ctx is over
			if uerr := e.Run(context.WithoutCancel(ctx), "", "umount", mounts[i]); uerr != nil && err == nil {
				err = fmt.Errorf("the new system cannot be unmounted: %w", uerr)
			}
		}
	}()

	disk := a.Disk.Path
	esp, root := partition(disk, 2), partition(disk, 3)
	inside := func(stdin string, argv ...string) error {
		return e.Run(ctx, stdin, append([]string{"chroot", e.Target}, argv...)...)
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
			if err := e.Run(ctx, layout, "sfdisk", "--quiet", "--wipe", "always", "--wipe-partitions", "always", disk); err != nil {
				return err
			}
			return run("udevadm", "settle")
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
			return run("cp", "-a", "--one-file-system", e.Source+"/.", e.Target)
		}},
		{"Writing the settings of this node", func() error {
			if err := e.ownDisk(ctx, id); err != nil {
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
		{"Making the disk bootable", func() error {
			if err := run("grub2-install", "--target=i386-pc", "--boot-directory="+filepath.Join(e.Target, "boot"), disk); err != nil {
				return err
			}
			return run("setfiles", "-r", e.Target, filepath.Join(e.Target, "etc/selinux/targeted/contexts/files/file_contexts"), e.Target)
		}},
		{"Finishing", func() error { return run("sync") }},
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
func (e Env) ownDisk(ctx context.Context, id string) error {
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
	// UEFI: the loader of the image looks for its settings in EFI/rocky, and a machine without a boot entry starts EFI/BOOT/BOOTX64.EFI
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
