// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// maxRuntimeBytes is the most the runtime file may hold: it is a few hundred bytes.
const maxRuntimeBytes = 64 * 1024

var (
	runtimeGUIDRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	runtimeRFUser   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	runtimePVEToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z][A-Za-z0-9._-]{0,31}![A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	runtimePVENode  = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)
	runtimeSysID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	runtimeUserRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$`)
	runtimeCredRe   = regexp.MustCompile(`^/etc/osbc-ha/[A-Za-z0-9._-]{1,64}$`)
	runtimeIfRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)
)

// RuntimePath is the end of a heartbeat path as the HA program uses it: addresses, not text.
type RuntimePath struct {
	Local netip.Addr `json:"local"`
	Peer  netip.Addr `json:"peer"`
}

// RuntimeVIP is a virtual address with the interface of the service link that carries it.
type RuntimeVIP struct {
	Iface  string       `json:"iface"`
	Prefix netip.Prefix `json:"prefix"`
}

// RuntimeFence is the peer's BMC (Method ipmi, or empty in a file of an older version) or Redfish endpoint (Method redfish).
type RuntimeFence struct {
	Method          string     `json:"method,omitempty"`
	Address         netip.Addr `json:"address"`
	User            string     `json:"user"`
	CredentialsFile string     `json:"credentials_file"`
	SystemGUID      string     `json:"system_guid,omitempty"`
	CipherSuite     int        `json:"cipher_suite,omitempty"`
	Port            int        `json:"port,omitempty"`
	SystemID        string     `json:"system_id,omitempty"`
	SystemUUID      string     `json:"system_uuid,omitempty"`
	CAFile          string     `json:"ca_file,omitempty"`
	Node            string     `json:"node,omitempty"`
	VMID            int        `json:"vmid,omitempty"`
}

// Runtime is what the HA program needs of the configuration, with the interfaces of the virtual addresses worked out: the program reads this file (made by
// the management service from the validated configuration) and nothing else, so that it needs no parser of the whole configuration.
type Runtime struct {
	NodeID  int          `json:"node_id"`
	Link    RuntimePath  `json:"link"`
	Second  RuntimePath  `json:"second"`
	Gateway netip.Addr   `json:"gateway"`
	VIPs    []RuntimeVIP `json:"vips"`
	// ManagementVIP is the management address of the pair with the management link that carries it (absent: the pair has none, or the file is of an older version).
	ManagementVIP *RuntimeVIP   `json:"management_vip,omitempty"`
	Fence         *RuntimeFence `json:"fence,omitempty"`
	PolicyName    string        `json:"policy"`
	HeartbeatMS   int           `json:"heartbeat_ms"`
	DeadMS        int           `json:"dead_ms"`
	// MediaRelay is the control port of this host's media relay, when it is another one than MediaRelayAddr (the file of every other pair stays as it was).
	MediaRelay string `json:"media_relay,omitempty"`

	// Policy is PolicyName as the arbiter takes it.
	Policy FencePolicy `json:"-"`
}

// Heartbeat is the interval of the heartbeats.
func (r Runtime) Heartbeat() time.Duration { return time.Duration(r.HeartbeatMS) * time.Millisecond }

// Dead is how long a path may be silent before it is lost.
func (r Runtime) Dead() time.Duration { return time.Duration(r.DeadMS) * time.Millisecond }

// MediaRelayAddr is the control port of the media relay of this node.
func (r Runtime) MediaRelayAddr() string {
	if r.MediaRelay != "" {
		return r.MediaRelay
	}
	return MediaRelayAddr
}

// HolderVIPs is the virtual addresses as the holder takes them: the service addresses, then the management address when the pair has one, so that it is
// taken, announced, checked and released with them, and a standby never holds it.
func (r Runtime) HolderVIPs() []VIP {
	out := make([]VIP, len(r.VIPs), len(r.VIPs)+1)
	for i, v := range r.VIPs {
		out[i] = VIP(v)
	}
	if r.ManagementVIP != nil {
		out = append(out, VIP(*r.ManagementVIP))
	}
	return out
}

// RuntimeFrom makes the runtime of this node from a configuration, which must be valid and have an HA section. The interface of a virtual address is the service
// link whose network holds it.
func RuntimeFrom(c config.Config) (Runtime, error) {
	if c.HA == nil {
		return Runtime{}, errors.New("the configuration has no ha section")
	}
	if err := c.Validate(); err != nil {
		return Runtime{}, err
	}
	h := c.HA
	addr := func(s string) netip.Addr { a, _ := netip.ParseAddr(s); return a }
	r := Runtime{
		NodeID:      h.NodeID,
		Link:        RuntimePath{Local: addr(h.Link.Local), Peer: addr(h.Link.Peer)},
		Second:      RuntimePath{Local: addr(h.Second.Local), Peer: addr(h.Second.Peer)},
		Gateway:     addr(h.Gateway),
		HeartbeatMS: h.Heartbeat(),
		DeadMS:      h.Dead(),
		PolicyName:  h.OnFenceFailure,
	}
	if host, port, err := net.SplitHostPort(strings.TrimPrefix(c.RTPEngine.Socket, "udp:")); err == nil {
		if host == "localhost" {
			host = "127.0.0.1"
		}
		if at := net.JoinHostPort(host, port); at != MediaRelayAddr && loopbackPort(at) { // a relay on another host is not this node's
			r.MediaRelay = at
		}
	}
	for _, s := range h.VIPs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Runtime{}, fmt.Errorf("ha.vips: %w", err)
		}
		iface := ""
		for _, n := range c.Interfaces {
			if n.Role != config.RoleService {
				continue
			}
			for _, a := range n.Addresses {
				if sp, err := netip.ParsePrefix(a); err == nil && sp.Bits() == p.Bits() && sp.Masked() == p.Masked() {
					iface = n.Name
				}
			}
		}
		if iface == "" {
			return Runtime{}, fmt.Errorf("ha.vips: %s is on no service link", s)
		}
		r.VIPs = append(r.VIPs, RuntimeVIP{Iface: iface, Prefix: p})
	}
	if h.ManagementVIP != "" {
		p, err := netip.ParsePrefix(h.ManagementVIP)
		if err != nil {
			return Runtime{}, fmt.Errorf("ha.management_vip: %w", err)
		}
		iface := ""
		for _, n := range c.Interfaces {
			if n.Role != config.RoleManagement {
				continue
			}
			for _, a := range n.Addresses {
				if mp, err := netip.ParsePrefix(a); err == nil && mp.Bits() == p.Bits() && mp.Masked() == p.Masked() {
					iface = n.Name
				}
			}
		}
		if iface == "" {
			return Runtime{}, fmt.Errorf("ha.management_vip: %s is on no management link", h.ManagementVIP)
		}
		r.ManagementVIP = &RuntimeVIP{Iface: iface, Prefix: p}
	}
	if f := h.Fence; f != nil {
		r.Fence = &RuntimeFence{Method: f.Method, Address: addr(f.Address), User: f.User, CredentialsFile: f.CredentialsFile, SystemGUID: f.SystemGUID, CipherSuite: f.CipherSuite,
			Port: f.Port, SystemID: f.SystemID, SystemUUID: f.SystemUUID, CAFile: f.CAFile, Node: f.Node, VMID: f.VMID}
	}
	if err := r.check(); err != nil {
		return Runtime{}, err
	}
	return r, nil
}

// loopbackPort says whether s is an address and a port of this host's loopback, in the usual form.
func loopbackPort(s string) bool {
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Addr().IsLoopback() && a.Port() != 0 && a.String() == s
}

// unicastAddr says an address may be a node's, a peer's, a gateway's or a BMC's: the rule of the configuration (not unspecified, loopback, multicast, link-local,
// zoned, IPv4-mapped, nor in 0.0.0.0/8 or 240.0.0.0/4, which holds the limited broadcast).
func unicastAddr(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		return b[0] != 0 && b[0] < 240
	}
	return true
}

// check refuses a runtime that could not come from a valid configuration: it holds the rules of the configuration for what the program does with the values
// (which address it probes, takes, fences), so that a corrupt file cannot make a decision the configuration would not.
func (r *Runtime) check() error {
	if r.NodeID != 1 && r.NodeID != 2 {
		return errors.New("node_id is 1 or 2")
	}
	// the four addresses of the heartbeat paths, then the gateway: each is a unicast address, and no two are the same
	own := map[netip.Addr]string{}
	for _, c := range []struct {
		name string
		a    netip.Addr
	}{{"link.local", r.Link.Local}, {"link.peer", r.Link.Peer}, {"second.local", r.Second.Local}, {"second.peer", r.Second.Peer}, {"gateway", r.Gateway}} {
		if !unicastAddr(c.a) {
			return fmt.Errorf("%s is not a unicast address", c.name)
		}
		if prev, dup := own[c.a]; dup {
			return fmt.Errorf("%s and %s are the same address", prev, c.name)
		}
		own[c.a] = c.name
	}
	if r.Link.Local.Is4() != r.Link.Peer.Is4() || r.Second.Local.Is4() != r.Second.Peer.Is4() {
		return errors.New("the two ends of a heartbeat path are of one address family")
	}
	if len(r.VIPs) == 0 || len(r.VIPs) > config.MaxVIPs {
		return fmt.Errorf("vips: 1 to %d", config.MaxVIPs)
	}
	vips := r.VIPs
	if r.ManagementVIP != nil {
		vips = append(append([]RuntimeVIP(nil), r.VIPs...), *r.ManagementVIP) // the same rules: a unicast address with its prefix on a link, no edge address, no duplicate
	}
	for _, v := range vips {
		a := v.Prefix.Addr()
		if !runtimeIfRe.MatchString(v.Iface) || v.Iface == "lo" || !v.Prefix.IsValid() || !unicastAddr(a) {
			return errors.New("a virtual address is not a unicast address with its prefix on a link")
		}
		if (a.Is4() && v.Prefix.Bits() < 8) || (a.Is6() && v.Prefix.Bits() < 48) || v.Prefix.Bits() > a.BitLen()-1 {
			return errors.New("a virtual address has a prefix length that no service network has")
		}
		if v.Prefix.Masked().Addr() == a || (a.Is4() && v.Prefix.Bits() < 31 && a == lastAddr(v.Prefix)) {
			return errors.New("a virtual address is the network or the broadcast address of its network")
		}
		if prev, dup := own[a]; dup {
			return fmt.Errorf("a virtual address is the same as %s, or is in the file twice", prev)
		}
		own[a] = "a virtual address"
	}
	if f := r.Fence; f != nil {
		if !unicastAddr(f.Address) {
			return errors.New("fence.address is not a unicast address")
		}
		if prev, dup := own[f.Address]; dup {
			return fmt.Errorf("fence.address is the same as %s: it is the peer's BMC, not a host of the pair", prev)
		}
		zero := func(g string) bool {
			return g == "00000000-0000-0000-0000-000000000000" || g == "ffffffff-ffff-ffff-ffff-ffffffffffff"
		}
		switch f.Method {
		case "", config.FenceIPMI:
			if !runtimeUserRe.MatchString(f.User) {
				return errors.New("fence.user is not an IPMI user name")
			}
			if !runtimeGUIDRe.MatchString(f.SystemGUID) || zero(f.SystemGUID) {
				return errors.New("fence.system_guid is the system GUID of the peer's BMC, in lower case")
			}
			if f.CipherSuite != 0 && f.CipherSuite != 3 && f.CipherSuite != 17 {
				return errors.New("fence.cipher_suite is 3 or 17")
			}
			if f.Port != 0 || f.SystemID != "" || f.SystemUUID != "" || f.CAFile != "" || f.Node != "" || f.VMID != 0 {
				return errors.New("fence: port, system_id, system_uuid, ca_file, node and vmid are for the redfish and proxmox methods")
			}
		case config.FenceRedfish:
			if !runtimeRFUser.MatchString(f.User) {
				return errors.New("fence.user is not a Redfish user name")
			}
			if f.CipherSuite != 0 {
				return errors.New("fence.cipher_suite is for the ipmi method")
			}
			if f.SystemGUID != "" {
				return errors.New("fence.system_guid is for the ipmi method")
			}
			if f.Node != "" || f.VMID != 0 {
				return errors.New("fence: node and vmid are for the proxmox method")
			}
			if !runtimeGUIDRe.MatchString(f.SystemUUID) || zero(f.SystemUUID) {
				return errors.New("fence.system_uuid is the UUID of the peer's system, in lower case")
			}
			if !runtimeSysID.MatchString(f.SystemID) {
				return errors.New("fence.system_id is not a system id")
			}
			if f.Port < 0 || f.Port > 65535 {
				return errors.New("fence.port is 1 to 65535")
			}
			if f.CAFile != "" && (!runtimeCredRe.MatchString(f.CAFile) || path.Clean(f.CAFile) != f.CAFile || strings.Contains(f.CAFile, "..")) {
				return fmt.Errorf("fence.ca_file is a file directly in %s", config.HACredentialsFolder)
			}
		case config.FenceProxmox:
			if !runtimePVEToken.MatchString(f.User) || len(f.User) > 128 {
				return errors.New("fence.user is not a Proxmox API token id")
			}
			if f.CipherSuite != 0 {
				return errors.New("fence.cipher_suite is for the ipmi method")
			}
			if f.SystemGUID != "" || f.SystemID != "" {
				return errors.New("fence: system_guid and system_id are not for the proxmox method")
			}
			if !runtimeGUIDRe.MatchString(f.SystemUUID) || zero(f.SystemUUID) {
				return errors.New("fence.system_uuid is the SMBIOS UUID of the peer's VM, in lower case")
			}
			if !runtimePVENode.MatchString(f.Node) {
				return errors.New("fence.node is not a Proxmox node name")
			}
			if f.VMID < config.MinProxmoxVMID || f.VMID > config.MaxProxmoxVMID {
				return errors.New("fence.vmid is not a Proxmox VM id")
			}
			if f.Port < 0 || f.Port > 65535 {
				return errors.New("fence.port is 1 to 65535")
			}
			if f.CAFile != "" && (!runtimeCredRe.MatchString(f.CAFile) || path.Clean(f.CAFile) != f.CAFile || strings.Contains(f.CAFile, "..")) {
				return fmt.Errorf("fence.ca_file is a file directly in %s", config.HACredentialsFolder)
			}
		default:
			return errors.New("fence.method is ipmi, redfish or proxmox")
		}
		if !runtimeCredRe.MatchString(f.CredentialsFile) || path.Clean(f.CredentialsFile) != f.CredentialsFile || strings.Contains(f.CredentialsFile, "..") {
			return fmt.Errorf("fence.credentials_file is a file directly in %s", config.HACredentialsFolder)
		}
	}
	if r.MediaRelay != "" && (!loopbackPort(r.MediaRelay) || r.MediaRelay == MediaRelayAddr) {
		return errors.New("media_relay is an address and a port on the loopback of this host")
	}
	switch r.PolicyName {
	case config.OnFenceFailureHold:
		r.Policy = HoldOnFenceFailure
	case config.OnFenceFailurePromote:
		r.Policy = PromoteOnFenceFailure
	default:
		return errors.New("policy is hold or promote")
	}
	if r.HeartbeatMS < config.MinHeartbeatMS || r.HeartbeatMS > config.MaxHeartbeatMS {
		return fmt.Errorf("heartbeat_ms is %d to %d", config.MinHeartbeatMS, config.MaxHeartbeatMS)
	}
	// the rule of the configuration, which is the rule of the runner of the heartbeats (five intervals and its margin)
	if r.DeadMS < 5*r.HeartbeatMS+int(DeadMargin/time.Millisecond) || r.DeadMS > config.MaxDeadMS {
		return fmt.Errorf("dead_ms is at least five heartbeats and %d ms, and at most %d", DeadMargin/time.Millisecond, config.MaxDeadMS)
	}
	return nil
}

// lastAddr is the last address of an IPv4 prefix (its broadcast address).
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1 //nolint:gosec // a prefix length of 0 to 32
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}) //nolint:gosec // bytes of a 32-bit value
}

// Marshal is the file the HA program reads.
func (r Runtime) Marshal() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// ParseRuntime reads the runtime file strictly: one JSON object, no unknown field, no trailing data, a bounded size, and every value checked.
func ParseRuntime(rd io.Reader) (Runtime, error) {
	raw, err := io.ReadAll(io.LimitReader(rd, maxRuntimeBytes+1))
	if err != nil {
		return Runtime{}, err
	}
	if len(raw) > maxRuntimeBytes {
		return Runtime{}, errors.New("the runtime file is too big")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r Runtime
	if err := dec.Decode(&r); err != nil {
		return Runtime{}, fmt.Errorf("the runtime file: %w", err)
	}
	if dec.More() {
		return Runtime{}, errors.New("the runtime file has data after the object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Runtime{}, errors.New("the runtime file has data after the object")
	}
	if err := r.check(); err != nil {
		return Runtime{}, err
	}
	// the file is the one this package writes: a key twice, a key in another case or an address written another way (what the decoder would take, the last one
	// winning) is not read, so that what an auditor sees in the file is what the program does
	canon, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canon, bytes.TrimSpace(raw)) {
		return Runtime{}, errors.New("the runtime file is not in the form this program writes")
	}
	return r, nil
}

// LoadRuntime reads the runtime file at path: a regular file (the checks are of the file that is open, and a link is not followed) that is owned by root or by
// the user of the service and that no group or other user can write, in the form ParseRuntime accepts.
func LoadRuntime(path string) (Runtime, error) {
	if err := checkParent(path); err != nil {
		return Runtime{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path of the runtime file, given by the unit
	if err != nil {
		return Runtime{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return Runtime{}, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return Runtime{}, errors.New("the runtime file is not a regular file that only its owner can write")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || (int(st.Uid) != os.Geteuid() && st.Uid != 0) { //nolint:gosec // a user id
		return Runtime{}, errors.New("the runtime file is owned by neither root nor the user of the service")
	}
	return ParseRuntime(f)
}

// checkParent refuses a runtime file in a directory that is a link, that is not owned by root or the user of the service, or that group or others can write: whoever
// can write there can replace the file. (The links above the directory are the system's: the paths are the unit's.)
func checkParent(path string) error {
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o022 != 0 {
		return errors.New("the directory of the runtime file is not a real directory that only its owner can write")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || (int(st.Uid) != os.Geteuid() && st.Uid != 0) { //nolint:gosec // a user id
		return errors.New("the directory of the runtime file is owned by neither root nor the user of the service")
	}
	return nil
}
