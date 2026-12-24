// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

// The pair (docs/ROADMAP.md, M4). Two SBCs on one site, one active, the other standby; the peers reach the pair on virtual addresses that the active node holds.
// The section says how the nodes reach each other (the HA link and a second heartbeat path on the management network), which addresses are virtual, the
// gateway each node probes, and how a node powers the other off before it takes over (the BMC of the peer; what unlocks it is in a file the configuration only
// names, so no field of the configuration, the exported one and the audit log included, can hold a password). It needs `interfaces`: the paths are named by the links they run on.

// Bounds and defaults.
const (
	MaxVIPs            = 8
	MinHeartbeatMS     = 100
	MaxHeartbeatMS     = 5000
	DefaultHeartbeatMS = 500
	MaxDeadMS          = 60000
	// HAHeartbeatPort is the UDP port of the heartbeats of the pair, on both paths: the service binds it, the firewall lets the peer in on it.
	HAHeartbeatPort = 7911
	// HASyncPort is the TCP port of the configuration replication between the nodes, on the heartbeat link only.
	HASyncPort = 7912
	// HADMQPort is the UDP port of the replication of the calls (dialogs and call slots) between the nodes, on the HA link only. The signalling script tells
	// that traffic by this port, so no listen port of the service may be it.
	HADMQPort           = 5090
	HACredentialsFolder = "/etc/osbc-ha/" //nolint:gosec // a folder name, not a credential

	FenceIPMI    = "ipmi"
	FenceRedfish = "redfish"
	FenceProxmox = "proxmox"

	// DefaultRedfishPort is the HTTPS port of a Redfish service when ha.fence.port is left out.
	DefaultRedfishPort = 443
	// DefaultProxmoxPort is the HTTPS port of the Proxmox VE API when ha.fence.port is left out.
	DefaultProxmoxPort = 8006
	MinProxmoxVMID     = 100
	MaxProxmoxVMID     = 999999999

	OnFenceFailureHold    = "hold"
	OnFenceFailurePromote = "promote"
)

var (
	fenceUserRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$`)
	guidRe      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	credFileRe  = regexp.MustCompile(`^/etc/osbc-ha/[A-Za-z0-9._-]{1,64}$`)
	// a Redfish user (any ASCII letters, digits and . _ - @, never a colon: HTTP Basic would cut it) and the id of a ComputerSystem
	redfishUserRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	redfishIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// a Proxmox VE API token id (user@realm!tokenname) and a node name
	proxmoxTokenRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z][A-Za-z0-9._-]{0,31}![A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	proxmoxNodeRe  = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)
)

const (
	zeroUUID = "00000000-0000-0000-0000-000000000000"
	onesUUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
)

// HA is the pair as one node sees it.
type HA struct {
	// NodeID is 1 or 2: the lower id wins a tie in the arbiter. The two nodes have different ids.
	NodeID int `json:"node_id"`
	// Link is the dedicated HA link: this node's address on it and the peer's.
	Link HAPath `json:"link"`
	// Second is the second heartbeat path, on the management network.
	Second HAPath `json:"second"`
	// VIPs are the virtual addresses the active node holds, with the prefix length of the service link they are on ("192.0.2.20/24").
	VIPs []string `json:"vips"`
	// ManagementVIP is the one address the active node holds on the management link, with the prefix length of that link ("10.0.0.20/24"): the GUI, the API and
	// SSH reach the active node on it, whichever node that is. Optional; the standby never holds it. It is the same on both nodes.
	ManagementVIP string `json:"management_vip,omitempty"`
	// Gateway is the address each node probes to know that it reaches the network upstream (the tie-break of the arbiter).
	Gateway string `json:"gateway"`
	// Fence is how a node powers the peer off. Nil: no way to fence, and OnFenceFailure says what a standby does then.
	Fence *HAFence `json:"fence,omitempty"`
	// OnFenceFailure is hold (the standby alarms, and tries a fence that failed again while the peer is silent) or promote (it takes over anyway, with the risk of two active nodes). There is no default.
	OnFenceFailure string `json:"on_fence_failure"`
	// HeartbeatMS and DeadMS are the interval of the heartbeats (500 by default) and how long a peer may be silent on a path before the path is lost (six
	// intervals by default; at least five and 100 ms: a path survives two lost heartbeats).
	HeartbeatMS int `json:"heartbeat_ms,omitempty"`
	DeadMS      int `json:"dead_ms,omitempty"`
}

// HAPath is the two ends of a heartbeat path.
type HAPath struct {
	Local string `json:"local"`
	Peer  string `json:"peer"`
}

// HAFence is the BMC of the peer. What unlocks it is in CredentialsFile (a file only root reads), never in the configuration: there is no field for a password.
type HAFence struct {
	Method          string `json:"method"`
	Address         string `json:"address,omitempty"`
	User            string `json:"user,omitempty"`
	CredentialsFile string `json:"credentials_file,omitempty"`
	// SystemGUID is the identity of the peer's BMC (`ipmitool mc guid`): the fence refuses to act on a BMC that reports another, because a BMC that is not the
	// peer's (a typo, a spare server, a reassigned address) that says "off" would put two nodes in charge. It is not a secret.
	SystemGUID string `json:"system_guid,omitempty"`
	// CipherSuite is the IPMI cipher suite of the ipmi method: 17 (SHA256 and AES, the default when left out or 0) or 3 (SHA1 and AES), for a BMC that cannot do 17.
	CipherSuite int `json:"cipher_suite,omitempty"`
	// The fields of the redfish method. Port is the HTTPS port (443 when left out), SystemID the id of the ComputerSystem the fence acts on
	// (/redfish/v1/Systems/<id>), SystemUUID its UUID property: the fence refuses to act on an endpoint that reports another (the identity, as the GUID is for
	// ipmi), and CAFile the PEM file (directly in the credentials folder) of the certificate authority that signed the endpoint's certificate (the system roots
	// when left out). The certificate is always verified: there is no way to turn that off.
	Port       int    `json:"port,omitempty"`
	SystemID   string `json:"system_id,omitempty"`
	SystemUUID string `json:"system_uuid,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
	// The fields of the proxmox method (besides address, port, user, credentials_file, system_uuid and ca_file, which mean what they do for redfish): Node is the
	// Proxmox node the peer's VM runs on, VMID its id, and User the API token id as Proxmox writes it (user@realm!tokenname); the credentials file holds the
	// token secret alone. SystemUUID is the SMBIOS UUID of the peer's VM (smbios1: uuid=... in its configuration).
	Node string `json:"node,omitempty"`
	VMID int    `json:"vmid,omitempty"`
}

// Heartbeat is the interval of the heartbeats in milliseconds.
func (h HA) Heartbeat() int { return orDefault(h.HeartbeatMS, DefaultHeartbeatMS) }

// Dead is how long a path may be silent, in milliseconds.
func (h HA) Dead() int { return orDefault(h.DeadMS, 6*h.Heartbeat()) }

// A node whose HA service crashed is heard again within haRestartMS and four heartbeats, in the worst case (internal/ha/crash_test.go measures it against the unit of
// the service). haRestartGood leaves some room on a busy machine.
const (
	haRestartMS   = 800
	haRestartGood = 1000
)

func (h HA) warnings() []Warning {
	room := h.Dead() - 4*h.Heartbeat()
	if room >= haRestartMS {
		return nil
	}
	dead := fmt.Sprintf("ha.dead_ms is %d", h.Dead())
	if h.DeadMS == 0 {
		dead = fmt.Sprintf("ha.dead_ms is left out, which is %d (six heartbeats)", h.Dead())
	}
	return []Warning{{Code: WarnHACrash, Level: LevelWarning,
		Text: fmt.Sprintf("%s: less four times ha.heartbeat_ms (%d) that leaves %d ms, and a node whose HA service has crashed needs up to %d ms to be back. The other node can take it for dead, power it off and take over, although it was about to be back.", dead, h.Heartbeat(), room, haRestartMS),
		Do:   fmt.Sprintf("Set ha.dead_ms to %d or more: four times ha.heartbeat_ms, and %d.", 4*h.Heartbeat()+haRestartGood, haRestartGood)}}
}

// TimingStep refuses a change of the timing of the heartbeats that is too big for one step. The two nodes take a change one after the other, and in between each hears
// the peer at the peer's pace and judges it by its own dead time: with 1000 ms on one side and a dead time of 600 ms on the other, a standby takes a healthy active
// node for dead and powers it off. What a node knows of its peer is as old as an interval of each node, and one lost round doubles that.
func (h HA) TimingStep(to HA) error {
	if h.Heartbeat() == to.Heartbeat() && h.Dead() == to.Dead() {
		return nil
	}
	need := 2*(h.Heartbeat()+to.Heartbeat()) + 100
	if need <= min(h.Dead(), to.Dead()) {
		return nil
	}
	return bad("ha.heartbeat_ms and ha.dead_ms: from %d/%d to %d/%d is too big a change for one commit: while the nodes take it one after the other, one could take the other for dead. Both dead times must be at least %d ms (twice the sum of the two intervals, and 100): change it in steps, with the longer dead time in between",
		h.Heartbeat(), h.Dead(), to.Heartbeat(), to.Dead(), need)
}

// PathsChanged says which heartbeat paths have other addresses in to.
func (h HA) PathsChanged(to HA) (link, second bool) {
	same := func(a, b string) bool { // one address can be written in several ways
		x, errX := netip.ParseAddr(a)
		y, errY := netip.ParseAddr(b)
		return a == b || (errX == nil && errY == nil && x == y)
	}
	differ := func(a, b HAPath) bool { return !same(a.Local, b.Local) || !same(a.Peer, b.Peer) }
	return differ(h.Link, to.Link), differ(h.Second, to.Second)
}

// PathStep refuses a change of the addresses of both heartbeat paths at once: a node that starts again on them does not hear its peer, which still uses the ones of
// before, and neither takes over by itself until they hear each other again.
func (h HA) PathStep(to HA) error {
	if link, second := h.PathsChanged(to); link && second {
		return bad("ha.link and ha.second: the addresses of both heartbeat paths are not changed in one commit: this node would not hear its peer, and neither would take over by itself until they hear each other again. Change one path on both nodes, wait until it is up, and then the other")
	}
	return nil
}

// linkPrefixes are the addresses, with their prefixes, of the links of a role.
func (c Config) linkPrefixes(role string) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range c.Interfaces {
		if n.Role != role {
			continue
		}
		for _, a := range n.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !unicast(a) || a.String() != s {
		return netip.Addr{}, false
	}
	return a, true
}

// edgeAddr says an address is the network address of its prefix, or the broadcast address of an IPv4 one: neither is an address a node has.
func edgeAddr(p netip.Prefix, a netip.Addr) bool {
	if a.Is4() && p.Bits() >= 31 || a.Is6() && p.Bits() >= 127 {
		return false
	}
	return a == p.Masked().Addr() || a.Is4() && a == lastAddr(p)
}

// routers are the next hops the links name: no address of the pair is one of them.
func (c Config) routers() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, n := range c.Interfaces {
		for _, g := range []string{n.Gateway, n.Gateway6} {
			if a, err := netip.ParseAddr(g); err == nil {
				out[a] = true
			}
		}
	}
	return out
}

func isLocal(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

func sameNetwork(prefixes []netip.Prefix, a netip.Addr) (netip.Prefix, bool) {
	for _, p := range prefixes {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func (c Config) validateHA() error {
	h := c.HA
	if h == nil {
		return nil
	}
	if h.NodeID != 1 && h.NodeID != 2 {
		return bad("ha.node_id is 1 or 2")
	}
	if len(c.Interfaces) == 0 {
		return bad("ha needs interfaces: the heartbeat paths are named by the links they run on")
	}
	for _, p := range []int{c.Listen.UDPPort, c.Listen.TCPPort, c.Listen.TLSPort} {
		if p == HADMQPort {
			return bad("a listen port of a pair cannot be %d: the nodes copy their calls to each other on it", HADMQPort)
		}
	}
	ha, mgmt, svc := c.linkPrefixes(RoleHA), c.linkPrefixes(RoleManagement), c.linkPrefixes(RoleService)
	routers := c.routers()
	// the paths
	check := func(name string, p HAPath, on []netip.Prefix, where string) error {
		l, ok := parseAddr(p.Local)
		if !ok || !isLocal(on, l) {
			return bad("ha.%s.local must be an address of %s", name, where)
		}
		r, ok := parseAddr(p.Peer)
		if !ok || r == l {
			return bad("ha.%s.peer must be an address other than the local one", name)
		}
		pf, ok := sameNetwork(on, r)
		if !ok || !pf.Contains(l) {
			return bad("ha.%s.peer must be in the network of the local address", name)
		}
		if edgeAddr(pf, r) || routers[r] {
			return bad("ha.%s.peer is the network or the broadcast address, or a router: it must be the peer node", name)
		}
		return nil
	}
	if err := check("link", h.Link, ha, "the HA link"); err != nil {
		return err
	}
	if err := check("second", h.Second, mgmt, "the management link"); err != nil {
		return err
	}
	// the virtual addresses
	if len(h.VIPs) == 0 || len(h.VIPs) > MaxVIPs {
		return bad("ha.vips has 1 to %d addresses", MaxVIPs)
	}
	all := append(append(append([]netip.Prefix{}, ha...), mgmt...), svc...)
	seen := map[netip.Addr]bool{}
	for _, s := range h.VIPs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.String() != s || !unicast(p.Addr()) {
			return bad("ha.vips: %s is not an address with its prefix length", show(s))
		}
		if seen[p.Addr()] {
			return bad("ha.vips: %s twice", s)
		}
		seen[p.Addr()] = true
		if isLocal(all, p.Addr()) {
			return bad("ha.vips: %s is an address of a link of this node: a virtual address is not", s)
		}
		onService := false
		for _, sp := range svc {
			if sp.Masked() == p.Masked() && sp.Bits() == p.Bits() {
				onService = true
			}
		}
		if !onService {
			return bad("ha.vips: %s is not in a network of a service link, with its prefix length", s)
		}
		if edgeAddr(p, p.Addr()) {
			return bad("ha.vips: %s is the network or the broadcast address (or the anycast address of an IPv6 subnet)", s)
		}
		if routers[p.Addr()] {
			return bad("ha.vips: %s is the router of a link: a virtual address never is", s)
		}
	}
	// the gateway
	g, ok := parseAddr(h.Gateway)
	if !ok {
		return bad("ha.gateway must be an address")
	}
	gp, ok := sameNetwork(svc, g)
	if !ok || seen[g] || isLocal(all, g) {
		return bad("ha.gateway must be an address in a network of a service link that is not an address of this node or a virtual address")
	}
	if edgeAddr(gp, g) {
		return bad("ha.gateway is the network or the broadcast address: it answers from any host, so it would say nothing")
	}
	// the fence
	if f := h.Fence; f != nil {
		if f.Method != FenceIPMI && f.Method != FenceRedfish && f.Method != FenceProxmox {
			return bad("ha.fence.method is %q, %q or %q", FenceIPMI, FenceRedfish, FenceProxmox)
		}
		a, ok := parseAddr(f.Address)
		if !ok {
			return bad("ha.fence.address must be the address of the peer's BMC")
		}
		mp, ok := sameNetwork(mgmt, a)
		if !ok || isLocal(mgmt, a) {
			return bad("ha.fence.address must be in the management network and not an address of this node")
		}
		if edgeAddr(mp, a) || routers[a] || a.String() == h.Link.Peer || a.String() == h.Second.Peer {
			return bad("ha.fence.address must be the peer's BMC: not a network or broadcast address, a router or the peer's own address")
		}
		switch f.Method {
		case FenceIPMI:
			if !fenceUserRe.MatchString(f.User) {
				return bad("ha.fence.user is 1 to 16 letters, digits, dots, dashes and underscores, beginning with a letter or a digit (the IPMI limit)")
			}
			if !guidRe.MatchString(f.SystemGUID) || f.SystemGUID == zeroUUID || f.SystemGUID == onesUUID {
				return bad("ha.fence.system_guid is the system GUID of the peer's BMC (ipmitool mc guid), in lower case: without it a BMC that is not the peer's could be taken for it")
			}
			if f.CipherSuite != 0 && f.CipherSuite != 3 && f.CipherSuite != 17 {
				return bad("ha.fence.cipher_suite is 3 or 17 (17 when left out)")
			}
			if f.Port != 0 || f.SystemID != "" || f.SystemUUID != "" || f.CAFile != "" || f.Node != "" || f.VMID != 0 {
				return bad("ha.fence: port, system_id, system_uuid, ca_file, node and vmid are for the %s and %s methods only", FenceRedfish, FenceProxmox)
			}
		case FenceProxmox:
			if !proxmoxTokenRe.MatchString(f.User) || len(f.User) > 128 {
				return bad("ha.fence.user is the API token id as Proxmox writes it, user@realm!tokenname (letters, digits, dots, dashes and underscores)")
			}
			if f.CipherSuite != 0 {
				return bad("ha.fence.cipher_suite is for the %s method only", FenceIPMI)
			}
			if f.SystemGUID != "" || f.SystemID != "" {
				return bad("ha.fence.system_guid and system_id are for the %s and %s methods: a Proxmox fence is pinned by system_uuid", FenceIPMI, FenceRedfish)
			}
			if !guidRe.MatchString(f.SystemUUID) || f.SystemUUID == zeroUUID || f.SystemUUID == onesUUID {
				return bad("ha.fence.system_uuid is the SMBIOS UUID of the peer's VM (smbios1: uuid=... in its Proxmox configuration), in lower case: without it a VM that is not the peer's could be taken for it")
			}
			if !proxmoxNodeRe.MatchString(f.Node) {
				return bad("ha.fence.node is the name of the Proxmox node the peer's VM runs on: 1 to 63 letters, digits and dashes")
			}
			if f.VMID < MinProxmoxVMID || f.VMID > MaxProxmoxVMID {
				return bad("ha.fence.vmid is the id of the peer's VM: %d to %d", MinProxmoxVMID, MaxProxmoxVMID)
			}
			if f.Port < 0 || f.Port > 65535 {
				return bad("ha.fence.port is 1 to 65535 (8006 when left out)")
			}
			if f.CAFile != "" && (!credFileRe.MatchString(f.CAFile) || path.Clean(f.CAFile) != f.CAFile || strings.Contains(f.CAFile, "..")) {
				return bad("ha.fence.ca_file is a file directly in %s", HACredentialsFolder)
			}
		default:
			if f.Node != "" || f.VMID != 0 {
				return bad("ha.fence: node and vmid are for the %s method only", FenceProxmox)
			}
			if !redfishUserRe.MatchString(f.User) {
				return bad("ha.fence.user is 1 to 64 letters, digits, dots, dashes, underscores and @, beginning with a letter or a digit")
			}
			if f.CipherSuite != 0 {
				return bad("ha.fence.cipher_suite is for the %s method only", FenceIPMI)
			}
			if f.SystemGUID != "" {
				return bad("ha.fence.system_guid is for the %s method only: a Redfish fence is pinned by system_uuid", FenceIPMI)
			}
			if !guidRe.MatchString(f.SystemUUID) || f.SystemUUID == zeroUUID || f.SystemUUID == onesUUID {
				return bad("ha.fence.system_uuid is the UUID of the peer's system (the UUID property of /redfish/v1/Systems/<id>), in lower case: without it an endpoint that is not the peer's could be taken for it")
			}
			if !redfishIDRe.MatchString(f.SystemID) {
				return bad("ha.fence.system_id is the id of the peer's ComputerSystem: 1 to 64 letters, digits, dots, dashes and underscores")
			}
			if f.Port < 0 || f.Port > 65535 {
				return bad("ha.fence.port is 1 to 65535 (443 when left out)")
			}
			if f.CAFile != "" && (!credFileRe.MatchString(f.CAFile) || path.Clean(f.CAFile) != f.CAFile || strings.Contains(f.CAFile, "..")) {
				return bad("ha.fence.ca_file is a file directly in %s", HACredentialsFolder)
			}
		}
		if !credFileRe.MatchString(f.CredentialsFile) || path.Clean(f.CredentialsFile) != f.CredentialsFile || strings.Contains(f.CredentialsFile, "..") {
			return bad("ha.fence.credentials_file is a file directly in %s", HACredentialsFolder)
		}
	}
	if err := c.validateManagementVIP(seen, all, mgmt, routers); err != nil {
		return err
	}
	if h.OnFenceFailure != OnFenceFailureHold && h.OnFenceFailure != OnFenceFailurePromote {
		return bad("ha.on_fence_failure is %q or %q: it is a decision for each site, there is no default", OnFenceFailureHold, OnFenceFailurePromote)
	}
	if h.HeartbeatMS != 0 && (h.HeartbeatMS < MinHeartbeatMS || h.HeartbeatMS > MaxHeartbeatMS) {
		return bad("ha.heartbeat_ms is %d to %d", MinHeartbeatMS, MaxHeartbeatMS)
	}
	if h.DeadMS != 0 && (h.DeadMS < 5*h.Heartbeat()+100 || h.DeadMS > MaxDeadMS) {
		return bad("ha.dead_ms is at least five heartbeats and 100 ms, and at most %d", MaxDeadMS)
	}
	// What the pair shares (shared.go) names only addresses both nodes have: the signalling and the media of a pair are on its virtual addresses, never on a
	// node's own, which the other node does not have and which the active node's configuration could not carry to it.
	isVIP := func(a string) bool {
		_, ok := seen[mustAddr(CanonicalHost(a))]
		return ok
	}
	for _, a := range c.Listen.All() {
		if !isVIP(a) {
			return bad("listen: %s is not a virtual address of the pair (ha.vips): a pair listens on its virtual addresses, so that both nodes have the same configuration", show(a))
		}
	}
	for _, a := range c.RTPEngine.MediaAddresses {
		if !isVIP(a) {
			return bad("rtpengine.media_addresses: %s is not a virtual address of the pair (ha.vips)", show(a))
		}
	}
	for _, tr := range c.Trunks {
		if tr.LocalAddress != "" && !isVIP(tr.LocalAddress) {
			return bad("trunk %q: local_address %s is not a virtual address of the pair (ha.vips)", tr.Name, show(tr.LocalAddress))
		}
		if tr.MediaAddress != "" && !isVIP(tr.MediaAddress) {
			return bad("trunk %q: media_address %s is not a virtual address of the pair (ha.vips)", tr.Name, show(tr.MediaAddress))
		}
	}
	return nil
}

// mustAddr is the address of a text that is one (the zero address otherwise, which no virtual address is).
func mustAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}

// validateManagementVIP holds ha.management_vip to the rules of the service virtual addresses, on the management link: an address with its prefix length in a
// network of a management link, which is no address of a link of this node, no network, broadcast or router address, and none of the pair's other addresses
// (the service virtual addresses, the peer's addresses, the peer's BMC, the gateway). seen holds the service virtual addresses.
func (c Config) validateManagementVIP(seen map[netip.Addr]bool, all, mgmt []netip.Prefix, routers map[netip.Addr]bool) error {
	h := c.HA
	if h.ManagementVIP == "" {
		return nil
	}
	p, err := netip.ParsePrefix(h.ManagementVIP)
	if err != nil || p.String() != h.ManagementVIP || !unicast(p.Addr()) {
		return bad("ha.management_vip: %s is not an address with its prefix length", show(h.ManagementVIP))
	}
	a := p.Addr()
	if seen[a] {
		return bad("ha.management_vip: %s is also a service virtual address (ha.vips): the two are different addresses", h.ManagementVIP)
	}
	if isLocal(all, a) {
		return bad("ha.management_vip: %s is an address of a link of this node: a virtual address is not", h.ManagementVIP)
	}
	onMgmt := false
	for _, mp := range mgmt {
		if mp.Masked() == p.Masked() && mp.Bits() == p.Bits() {
			onMgmt = true
		}
	}
	if !onMgmt {
		return bad("ha.management_vip: %s is not in a network of the management link, with its prefix length", h.ManagementVIP)
	}
	if edgeAddr(p, a) {
		return bad("ha.management_vip: %s is the network or the broadcast address (or the anycast address of an IPv6 subnet)", h.ManagementVIP)
	}
	if routers[a] {
		return bad("ha.management_vip: %s is the router of a link: a virtual address never is", h.ManagementVIP)
	}
	if s := a.String(); s == h.Link.Peer || s == h.Second.Peer || s == h.Gateway {
		return bad("ha.management_vip: %s is the address of the peer or the gateway of the pair", h.ManagementVIP)
	}
	if f := h.Fence; f != nil && f.Address == a.String() {
		return bad("ha.management_vip: %s is the address of the peer's BMC", h.ManagementVIP)
	}
	return nil
}
