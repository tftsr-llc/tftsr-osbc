// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/console/seed"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

const (
	seedMark    = "/var/lib/osbc-console/seed-id" // the drive that was read last
	connections = "/etc/NetworkManager/system-connections"
	seedPrefix  = "first-boot-" // the settings of the network that the drive gave; the set-up of the SBC takes them away
	dnsConf     = "/etc/NetworkManager/conf.d/90-osbc-dns.conf"
)

var linkName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{0,14}$`)

// Seed reads the drive a hypervisor gave this machine, at its start, as long as it is not set up as an SBC (docs/CONSOLE.md). nics are its network ports.
func (e *Env) Seed(ctx context.Context, nics []installer.NIC, out io.Writer) error {
	if e.exists(apiConf) {
		return nil
	}
	j := &job{Env: e, out: out}
	l, err := j.media(ctx)
	if err != nil {
		return err
	}
	l = slices.DeleteFunc(l, func(d blockDev) bool {
		return !strings.EqualFold(d.Label, "cidata") || (d.FSType != "iso9660" && d.FSType != "vfat")
	})
	if len(l) == 0 {
		_, _ = fmt.Fprintln(out, "osbc-console: this machine has no drive with first settings (cidata)")
		return nil
	}
	var files [3]string
	if err := j.withMedium(ctx, l[0], true, func(dir string) error {
		for i, n := range []string{"meta-data", "user-data", "network-config"} {
			b, err := readPlain(filepath.Join(dir, n), seed.MaxFile)
			if err != nil && (i == 0 || !errors.Is(err, os.ErrNotExist)) {
				return err
			}
			files[i] = string(b)
		}
		return nil
	}); err != nil {
		return err
	}
	s, err := seed.Read(files[0], files[1], files[2])
	if err != nil {
		return err
	}
	if b, err := e.readFile(seedMark, 1<<10); err == nil && strings.TrimSpace(string(b)) == s.ID {
		return nil // the operator may have changed something since
	}
	if len(s.Ignored) > 0 {
		slices.Sort(s.Ignored)
		_, _ = fmt.Fprintf(out, "osbc-console: the drive asks for more than an SBC takes from it: %s\n", strings.Join(s.Ignored, ", "))
	}
	if keys := AdminKeyLines(strings.Join(s.Keys, "\n")); len(keys) > 0 {
		keys = slices.DeleteFunc(keys, func(k sshkey.Key) bool {
			u := e.keyUser(k)
			if u != "" {
				_, _ = fmt.Fprintf(out, "osbc-console: the SSH key %s of the drive belongs to the user %s and is left out\n", k.Fingerprint(), u)
			}
			return u != ""
		})
		if err := e.setAdminKeys("the drive of the hypervisor", keys); err != nil {
			return err
		}
	} else {
		_, _ = fmt.Fprintln(out, "osbc-console: the drive has no SSH key that the console takes (ed25519, ECDSA, RSA from 3072 bits)")
	}
	if s.Hostname != "" {
		if err := e.writeFile("/etc/hostname", []byte(s.Hostname+"\n"), 0o644, ""); err != nil {
			return err
		}
		if err := e.Run(ctx, Proc{Prog: "sysctl", Args: []string{"--quiet", "--write", "kernel.hostname=" + s.Hostname}, Out: out}); err != nil {
			_, _ = fmt.Fprintln(out, "osbc-console: the host name holds from the next start")
		}
	}
	if err := e.seedNetwork(s, nics); err != nil {
		return err
	}
	if err := e.SyncKeys(); err != nil {
		return err
	}
	return e.writeFile(seedMark, []byte(s.ID+"\n"), 0o644, "")
}

func (e *Env) seedNetwork(s seed.Seed, nics []installer.NIC) error {
	if len(s.Links) == 0 {
		return nil
	}
	docs := map[string]string{}
	for _, l := range s.Links {
		i := slices.IndexFunc(nics, func(n installer.NIC) bool {
			return (l.MAC != "" && n.MAC == l.MAC) || (l.MAC == "" && n.Name == l.Name)
		})
		if i < 0 || !linkName.MatchString(nics[i].Name) || (len(l.Addresses) == 0 && !l.DHCP) {
			continue
		}
		n := nics[i].Name
		var b strings.Builder
		fmt.Fprintf(&b, "[connection]\nid=%s%s\ntype=ethernet\ninterface-name=%s\nautoconnect=true\n", seedPrefix, n, n)
		for _, f := range []struct{ name, gateway string }{{"ipv4", l.Gateway}, {"ipv6", l.Gateway6}} {
			fmt.Fprintf(&b, "\n[%s]\n", f.name)
			k := 0
			for _, a := range l.Addresses {
				if strings.Contains(a, ":") == (f.name == "ipv6") {
					k++
					fmt.Fprintf(&b, "address%d=%s\n", k, a)
				}
			}
			switch {
			case k > 0:
				b.WriteString("method=manual\n")
				if f.gateway != "" {
					fmt.Fprintf(&b, "gateway=%s\n", f.gateway)
				}
			case l.DHCP && f.name == "ipv4":
				b.WriteString("method=auto\n")
			default:
				b.WriteString("method=disabled\n")
			}
		}
		docs[seedPrefix+n+".nmconnection"] = b.String()
	}
	if len(docs) == 0 {
		return errors.New("no network port of this machine is one that the drive names")
	}
	if err := e.dropSeedNetwork(); err != nil {
		return err
	}
	for n, d := range docs {
		if err := e.writeFile(connections+"/"+n, []byte(d), 0o600, ""); err != nil {
			return err
		}
	}
	if len(s.DNS) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(e.path(dnsConf)), 0o755); err != nil { //nolint:gosec // as the package NetworkManager makes it
		return err
	}
	return e.writeFile(dnsConf, []byte("# from the drive of the hypervisor\n[global-dns-domain-*]\nservers="+strings.Join(s.DNS, ",")+"\n"), 0o644, "")
}

func (e *Env) dropSeedNetwork() error {
	es, err := os.ReadDir(e.path(connections))
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(e.path(connections), 0o700)
	}
	if err != nil {
		return err
	}
	for _, d := range es {
		if strings.HasPrefix(d.Name(), seedPrefix) {
			if err := os.Remove(filepath.Join(e.path(connections), d.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
