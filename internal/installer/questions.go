// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// MinDisk is the smallest disk an SBC is installed on (docs/SYSTEM-REQUIREMENTS.md: the journal and the kept release need the room).
const MinDisk = 20 << 30

const maxDNS = 3

// Disk is a disk of the machine. Holds says what is on it, empty for a blank one. Serial and WWN tell two disks of the same kind apart.
type Disk struct {
	Path, Model, Holds string
	Size               uint64
	Serial, WWN, Tran  string
	HCTL               string // where a SCSI disk is attached
	Array              bool   // it is a part of a RAID array or a volume group
	Refused            string // why it cannot be chosen
}

func (d Disk) usable() bool { return d.Refused == "" && d.Size >= MinDisk }

// NIC is a network port of the machine.
type NIC struct {
	Name, MAC string
	Up        bool // it has a link
	Unknown   bool // whether it has a link cannot be read
}

// Host is what the installer found.
type Host struct {
	Disks []Disk
	NICs  []NIC
}

// Answers is what the operator chose. Password is a secret: it is in no other field, and String does not show it.
type Answers struct {
	Hostname string
	Disk     Disk
	Links    []config.Interface
	DNS      []string
	Admin    string
	Password string
	SSHKey   string
}

// String shows the answers without the password.
func (a Answers) String() string {
	return fmt.Sprintf("installation of %s on %s", a.Hostname, a.Disk.Path)
}

// GoString is String, so that no format shows the password.
func (a Answers) GoString() string { return a.String() }

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Config is the first configuration of the node: its links, a SIP listener (UDP 5060) and the media relay on the service links, and no trunk yet.
func (a Answers) Config() (config.Config, error) {
	c := config.Config{Interfaces: a.Links, Trunks: []config.Trunk{}, Routes: []config.Route{}}
	var service []string
	for _, l := range a.Links {
		if l.Role == config.RoleService {
			for _, s := range l.Addresses {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return config.Config{}, err
				}
				service = append(service, p.Addr().String())
			}
		}
	}
	if len(service) == 0 {
		return config.Config{}, errors.New("there is no service link")
	}
	c.Listen = config.Listen{Address: service[0], Addresses: service[1:], UDPPort: 5060}
	c.RTPEngine = config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: service}
	if err := c.Validate(); err != nil {
		return config.Config{}, err
	}
	return c, nil
}

// Ask asks everything, shows the summary and returns the answers once the operator has typed the word and the name of the disk.
func Ask(c *Console, h Host) (Answers, error) {
	if len(h.NICs) == 0 {
		return Answers{}, errors.New("this machine has no network port that the installer knows")
	}
	if !slices.ContainsFunc(h.Disks, Disk.usable) {
		return Answers{}, fmt.Errorf("this machine has no free disk of at least %d GB that the installer can use", MinDisk>>30)
	}
	for {
		a, err := questions(c, h)
		if err != nil {
			return Answers{}, err
		}
		again, err := confirm(c, a)
		if err != nil {
			return Answers{}, err
		}
		if !again {
			return a, nil
		}
	}
}

func questions(c *Console, h Host) (a Answers, err error) {
	if a.Hostname, err = ask(c, "Host name of this node", func(s string) (string, error) {
		if !hostRe.MatchString(s) {
			return "", errors.New("lower case letters, digits and '-', at most 63, no '-' at the ends")
		}
		return s, nil
	}); err != nil {
		return a, err
	}
	c.Say("\nDisks of this machine:")
	for i, d := range h.Disks {
		c.Say("  %d  %s", i+1, describe(d))
	}
	if a.Disk, err = ask(c, "Disk to install on (it is erased)", func(s string) (Disk, error) {
		i, err := number(s, len(h.Disks))
		if err != nil {
			return Disk{}, err
		}
		if r := h.Disks[i].Refused; r != "" {
			return Disk{}, fmt.Errorf("the disk cannot be used: %s", r)
		}
		if h.Disks[i].Size < MinDisk {
			return Disk{}, fmt.Errorf("the disk must have at least %d GB", MinDisk>>30)
		}
		return h.Disks[i], nil
	}); err != nil {
		return a, err
	}

	n := &network{c: c, nics: h.NICs}
	c.Say("\nManagement link: the web interface, the API and SSH. It carries no calls.")
	if err := n.link(config.RoleManagement); err != nil {
		return a, err
	}
	for {
		c.Say("\nService link: SIP signalling and audio.")
		if err := n.link(config.RoleService); err != nil {
			return a, err
		}
		if len(n.links) >= config.MaxInterfaces-4 { // room for a bond, its ports and the HA link
			break
		}
		more, err := c.yes("Another service link?")
		if err != nil {
			return a, err
		}
		if !more {
			break
		}
	}
	pair, err := c.yes("\nWill this node be one of an active/standby pair?")
	if err != nil {
		return a, err
	}
	if pair {
		c.Say("HA link: a private link to the other node. The pair itself is formed in the web interface, once both nodes are installed and have a license.")
		if err := n.link(config.RoleHA); err != nil {
			return a, err
		}
	}
	a.Links = n.links

	c.Say("\nName servers: the clock of the SBC is set from time servers that are found by name.")
	if a.DNS, err = ask(c, "Name servers (addresses, separated by commas)", nameServers); err != nil {
		return a, err
	}

	c.Say("\nThe first administrator of the web interface.")
	if a.Admin, err = ask(c, "User name", func(s string) (string, error) { return s, auth.CheckName(s) }); err != nil {
		return a, err
	}
	for {
		p, err := c.secret("Password (12 characters or more, not shown)")
		if err != nil {
			return a, err
		}
		again, err := c.secret("The same password again")
		if err != nil {
			return a, err
		}
		if err := auth.CheckPassword(a.Admin, p); err != nil {
			c.Say("  %s", clean(strings.TrimPrefix(err.Error(), "auth: ")))
			continue
		}
		if p != again {
			c.Say("  the two are not the same")
			continue
		}
		a.Password = p
		break
	}
	c.Say("\nSSH is for the user osbcadmin, with a key only. The key can be left out: the console and the web interface still work.")
	a.SSHKey, err = ask(c, "SSH public key (one line, or empty)", publicKey)
	return a, err
}

func describe(d Disk) string {
	s := fmt.Sprintf("%s  %d GB  %s", clean(d.Path), d.Size>>30, clean(d.Model))
	if d.Tran != "" {
		s += "  " + clean(d.Tran)
	}
	if d.Serial != "" {
		s += "  serial " + clean(d.Serial)
	} else if d.WWN != "" {
		s += "  id " + clean(d.WWN)
	} else {
		s += "  no serial number"
	}
	if d.Holds != "" {
		s += "  holds: " + clean(d.Holds)
	}
	if d.Refused != "" {
		s += "  CANNOT BE USED: " + clean(d.Refused)
	}
	return s
}

func confirm(c *Console, a Answers) (again bool, err error) {
	c.Say("\n---- Summary ----")
	c.Say("Host name      %s", a.Hostname)
	for _, l := range a.Links {
		if l.Role == "" {
			continue
		}
		s := fmt.Sprintf("%-10s     %s on %s", l.Role, strings.Join(l.Addresses, " "), l.Name)
		if l.Gateway != "" {
			s += ", gateway " + l.Gateway
		}
		if len(l.AllowedSources) != 0 {
			s += ", open to " + strings.Join(l.AllowedSources, " ")
		}
		c.Say("%s", s)
	}
	c.Say("Name servers   %s", strings.Join(a.DNS, " "))
	c.Say("Administrator  %s", a.Admin)
	if a.SSHKey == "" {
		c.Say("SSH            no key")
	} else {
		c.Say("SSH            user osbcadmin, with the key given")
	}
	c.Say("Disk           %s", describe(a.Disk))
	c.Say("\nEVERYTHING ON %s WILL BE ERASED.", clean(a.Disk.Path))
	if a.Disk.Array {
		c.Say("THIS DISK IS PART OF A RAID ARRAY OR A VOLUME GROUP: erasing it can destroy the data on the other disks of the array too.")
	}
	name := strings.TrimPrefix(a.Disk.Path, "/dev/")
	for {
		w, err := ask(c, "Type install, change or cancel", func(s string) (string, error) {
			if s != "install" && s != "change" && s != "cancel" {
				return "", errors.New("one of the three words")
			}
			return s, nil
		})
		if err != nil {
			return false, err
		}
		switch w {
		case "cancel":
			return false, ErrCancelled
		case "change":
			return true, nil
		}
		_, _ = fmt.Fprintf(c.out, "Type the name of the disk to erase it (%s): ", clean(name))
		s, err := c.line()
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(s) == name {
			return false, nil
		}
		c.Say("  that is not its name: nothing was erased")
	}
}

func nameServers(s string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(f))
		if err != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
			return nil, errors.New("give the addresses of 1 to 3 name servers")
		}
		if slices.Contains(out, a.String()) {
			return nil, errors.New("the same address twice")
		}
		out = append(out, a.String())
	}
	if len(out) > maxDNS {
		return nil, errors.New("give the addresses of 1 to 3 name servers")
	}
	return out, nil
}

var keyTypes = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}

// publicKey checks one public key in the form of authorized_keys, without options: an option could run a command, and a private key is no public key.
func publicKey(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	bad := errors.New("that is not a public key: one line that starts with, for example, ssh-ed25519")
	f := strings.Fields(s)
	if len(f) < 2 || !slices.Contains(keyTypes, f[0]) || clean(s) != s {
		return "", bad
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(b) < 4 {
		return "", bad
	}
	// the key says its own type
	n := uint64(binary.BigEndian.Uint32(b))
	if n != uint64(len(f[0])) || uint64(len(b)) <= 4+n || string(b[4:4+n]) != f[0] {
		return "", bad
	}
	return strings.Join(f, " "), nil
}

func vlanTag(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 4094 {
		return 0, errors.New("a VLAN tag is 1 to 4094; leave it empty for no VLAN")
	}
	return n, nil
}
