// SPDX-License-Identifier: AGPL-3.0-only

// Package config is the SBC's configuration model. It is the single source of
// truth that the API, CLI and GUI edit and the renderers turn into Kamailio,
// RTPEngine and firewall files. Every value that is later written into a
// generated file is validated here against a strict allow-list, so a renderer
// never has to escape and a hostile value cannot inject config.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Limits.
const (
	MaxTrunks = 1000
	MaxRoutes = 7000 // one row each in the route table; with the longest names and prefixes they take about 900 KiB of the 1 MiB a configuration document may be (MaxConfigBytes)
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("config: invalid")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

var (
	nameRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	prefixRe = regexp.MustCompile(`^[0-9]{1,32}$`)
	// transferCodeRe is a transfer code: a pattern of wildcards only is taken at a fixed length, never open-ended.
	transferCodeRe = regexp.MustCompile(`^(X+|X*[0-9*#+][0-9*#+X]*[.]?)$`)
	hexNumberRe    = regexp.MustCompile(`^0[xX][0-9a-fA-F]*$`)
	hostnameRe     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// Config is the whole SBC configuration.
type Config struct {
	Listen    Listen    `json:"listen"`
	RTPEngine RTPEngine `json:"rtpengine"`
	Trunks    []Trunk   `json:"trunks"`
	// ProxySets are named lists of trusted addresses that trunks refer to (trusted.go).
	ProxySets []ProxySet `json:"proxy_sets,omitempty"`
	Routes    []Route    `json:"routes"`
	Timers    Timers     `json:"timers"`
	Security  Security   `json:"security"`
	// Classification are the rules that admit or refuse a source before the trunks and security.allowed_sources are read (classification.go).
	Classification []ClassificationRule `json:"classification,omitempty"`
	// Routing are the ordered rules that pick a trunk before routes is read (routing.go).
	Routing []RoutingRule `json:"routing,omitempty"`
	// NumberRules edit the number asked for, before routing or before the call is sent (number_rules.go).
	NumberRules []NumberRule `json:"number_rules,omitempty"`
	// TLSContexts are the named certificate sets the TLS listener and the TLS trunks refer to (see tls.go).
	TLSContexts []TLSContext `json:"tls_contexts,omitempty"`
	// Interfaces are the host's network links and the role of each (interfaces.go). Absent: the addresses are used as given.
	Interfaces []Interface `json:"interfaces,omitempty"`
	// Emergency turns the emergency class on (a paid, licensed feature): see Emergency. Nil means off.
	Emergency *Emergency `json:"emergency,omitempty"`
	// LoST routes emergency calls by location (a paid, licensed feature): see LoST. Nil means off.
	LoST *LoST `json:"lost,omitempty"`
	// MSRP is the relay of text-to-911 and RCS sessions (a paid feature, docs/MSRP.md). Nil means off.
	MSRP *MSRP `json:"msrp,omitempty"`
	// SIPREC records calls at recording servers (a paid, licensed feature): see SIPREC. Nil means off.
	SIPREC *SIPREC `json:"siprec,omitempty"`
	// I3Logging sends NENA i3 LogEvents to the agency's Logging Services (a paid, licensed feature): see I3Logging. Nil means off. Not active yet.
	I3Logging *I3Logging `json:"i3_logging,omitempty"`
	// Capture sends a copy of the signalling and of the media statistics to monitoring tools: see Capture. Nil means off.
	Capture *Capture `json:"capture,omitempty"`
	// TopologyHiding replaces the addresses of the network behind the SBC in the Via, Record-Route and Contact headers (docs/TOPOLOGY.md). Nil means off.
	TopologyHiding *TopologyHiding `json:"topology_hiding,omitempty"`
	// HA makes this node one of a pair (ha.go). Nil means a single SBC.
	HA *HA `json:"ha,omitempty"`
	// Logging is how long the host keeps its journal (logging.go). Nil means the default, 30 days.
	Logging *Logging `json:"logging,omitempty"`
	// Monitoring tells the management interface where the operator's Grafana is (monitoring.go). Nil means none.
	Monitoring *Monitoring `json:"monitoring,omitempty"`
	// CDR is the call detail record store of this node (cdr.go, docs/CDR.md). Nil means the defaults.
	CDR *CDR `json:"cdr,omitempty"`
	// SNMP lets a monitoring system read the state of the SBC over SNMPv3 (snmp.go). Nil means off.
	SNMP *SNMP `json:"snmp,omitempty"`
}

// Timers are the call-handling limits. The zero value means "use the default".
type Timers struct {
	// RingSeconds is how long a call may ring or queue before the SBC gives up on it
	// (default 300). A PSAP may legitimately queue a call far longer than an enterprise. It does not apply to an unanswered 911 call, which is not ended by time.
	RingSeconds int `json:"ring_seconds"`
	// MaxCallSeconds is the age at which an answered call is reported as long (default 12 h). The call is not ended: only a BYE or a person ends one.
	MaxCallSeconds int `json:"max_call_seconds"`
	// NoProgressSeconds is how long a destination may answer with nothing but 100 Trying before the SBC moves the call to the next destination (a
	// trunk's alternate address, the default trunk of a location overflow, the next name of a routing rule). 0 (the default) means no limit but the ring
	// time. A destination that has sent 180 or 183 has taken the call and keeps it.
	NoProgressSeconds int `json:"no_progress_seconds,omitempty"`
	// ShutdownWaitSeconds is how long a shutdown or reboot that somebody asked for waits at most for the calls that are up (default 900). Calls still up then
	// end with the host. See docs/MAINTENANCE.md, "Shutdown and reboot".
	ShutdownWaitSeconds int `json:"shutdown_wait_seconds,omitempty"`
}

// Timer defaults and bounds.
const (
	DefaultRingSeconds    = 300
	DefaultMaxCallSeconds = 43200
	MinRingSeconds        = 30
	MaxRingSeconds        = 3600
	MinMaxCallSeconds     = 3600
	MinNoProgressSeconds  = 2
	MaxNoProgressSeconds  = 20
	MaxMaxCallSeconds     = 172800

	DefaultShutdownWaitSeconds = 900
	MinShutdownWaitSeconds     = 60
	MaxShutdownWaitSeconds     = 3600
)

// Ring returns the ring timeout in seconds, applying the default.
func (t Timers) Ring() int {
	if t.RingSeconds == 0 {
		return DefaultRingSeconds
	}
	return t.RingSeconds
}

// MaxCall returns the answered-call cap in seconds, applying the default.
func (t Timers) MaxCall() int {
	if t.MaxCallSeconds == 0 {
		return DefaultMaxCallSeconds
	}
	return t.MaxCallSeconds
}

// ShutdownWait returns the most a shutdown waits for calls, in seconds, applying the default.
func (t Timers) ShutdownWait() int {
	if t.ShutdownWaitSeconds == 0 {
		return DefaultShutdownWaitSeconds
	}
	return t.ShutdownWaitSeconds
}

// NoProgress returns the time in seconds a destination may send 100 Trying alone, or 0 for no limit.
func (t Timers) NoProgress() int { return t.NoProgressSeconds }

func (t Timers) validate() error {
	if r := t.Ring(); t.RingSeconds < 0 || r < MinRingSeconds || r > MaxRingSeconds {
		return bad("ring_seconds must be %d-%d", MinRingSeconds, MaxRingSeconds)
	}
	if n := t.NoProgressSeconds; n != 0 && (n < MinNoProgressSeconds || n > MaxNoProgressSeconds || n >= t.Ring()) {
		return bad("no_progress_seconds must be 0 (off) or %d-%d, and under ring_seconds", MinNoProgressSeconds, MaxNoProgressSeconds)
	}
	if m := t.MaxCall(); t.MaxCallSeconds < 0 || m < MinMaxCallSeconds || m > MaxMaxCallSeconds {
		return bad("max_call_seconds must be %d-%d", MinMaxCallSeconds, MaxMaxCallSeconds)
	}
	if w := t.ShutdownWait(); t.ShutdownWaitSeconds < 0 || w < MinShutdownWaitSeconds || w > MaxShutdownWaitSeconds {
		return bad("shutdown_wait_seconds must be %d-%d", MinShutdownWaitSeconds, MaxShutdownWaitSeconds)
	}
	return nil
}

// Listen describes the SIP listeners. A zero port disables that transport.
type Listen struct {
	Address string `json:"address"` // IP address to bind and advertise
	// Addresses are more addresses the SIP listeners are opened on, with the same ports: another service link, or the other address family. With
	// interfaces, each must be an address of a service link that carries signaling. A trunk sends from the one its local_address names (Address by
	// default).
	Addresses []string `json:"addresses,omitempty"`
	UDPPort   int      `json:"udp_port"`
	TCPPort   int      `json:"tcp_port"`
	TLSPort   int      `json:"tls_port"`
	// TLSContext names the TLS context whose certificate the TLS listener presents. Required with tls_port.
	TLSContext string `json:"tls_context,omitempty"`
}

// MaxListenAddresses bounds Listen.Addresses.
const MaxListenAddresses = 7

// All returns every address the SIP listeners are opened on, in canonical form, the primary one first. Call it on a validated configuration.
func (l Listen) All() []string {
	out := []string{CanonicalHost(l.Address)}
	for _, a := range l.Addresses {
		out = append(out, CanonicalHost(a))
	}
	return out
}

// The relay's RTP port range (the port-min and port-max of its packaged configuration; a test keeps them equal). No SIP listener may use a port inside it on an
// address the relay also uses.
const (
	MediaPortMin = 16384
	MediaPortMax = 65535 // 49152 ports, four a call: 12288 calls on one media address
)

// The kernel's ephemeral port range (net.ipv4.ip_local_port_range in packaging/sbc/sysctl-osbc.conf; a test keeps them equal). A fixed listener may
// not use a port inside it: an outgoing connection the kernel gave the port to first would keep the service from binding it.
const (
	EphemeralPortMin = 10000
	EphemeralPortMax = 16383
)

// Realms are the media addresses of the relay in canonical form, in the order they are written: the relay's interfaces, one realm for each.
func (c Config) Realms() []string {
	out := make([]string, len(c.RTPEngine.MediaAddresses))
	for i, a := range c.RTPEngine.MediaAddresses {
		out[i] = CanonicalHost(a)
	}
	return out
}

// MediaAddressFor is the media address a SIP address of the SBC goes with: the media address of the same family on the same link when there are interfaces (the
// link of the SIP address is the link of its media), else the first of the family. "" when there is none.
func (c Config) MediaAddressFor(sip string) string {
	sip = CanonicalHost(sip)
	v6 := isV6(sip)
	media := c.Realms()
	for _, l := range c.Interfaces {
		on := false
		own := map[string]bool{}
		for _, a := range c.linkAddresses(l) {
			own[a] = true
			on = on || a == sip
		}
		if !on {
			continue
		}
		for _, m := range media {
			if isV6(m) == v6 && own[m] {
				return m
			}
		}
	}
	for _, m := range media {
		if isV6(m) == v6 {
			return m
		}
	}
	return ""
}

// MediaOf is the media address of the trunk's side of a call.
func (t Trunk) MediaOf(c Config) string {
	if t.MediaAddress != "" {
		return CanonicalHost(t.MediaAddress)
	}
	return c.MediaAddressFor(t.Local(c.Listen))
}

// PortOf is the port of the listener of a transport (0 when there is none).
func (l Listen) PortOf(transport string) int {
	switch transport {
	case "udp":
		return l.UDPPort
	case "tcp":
		return l.TCPPort
	case "tls":
		return l.TLSPort
	}
	return 0
}

// families says which address families the listen addresses have.
func (l Listen) families() (v4, v6 bool) {
	for _, a := range l.All() {
		if isV6(a) {
			v6 = true
		} else {
			v4 = true
		}
	}
	return v4, v6
}

// Local is the address the trunk sends from: its local_address, or the primary listen address.
func (t Trunk) Local(l Listen) string {
	if t.LocalAddress != "" {
		return CanonicalHost(t.LocalAddress)
	}
	return CanonicalHost(l.Address)
}

// RTPEngine locates the media relay's ng control socket, e.g. udp:127.0.0.1:22222.
type RTPEngine struct {
	Socket string `json:"socket"`
	// MediaAddresses are the addresses RTPEngine advertises in the SDP it writes (the interface= lines of
	// rtpengine.conf). The SBC checks every SDP it is about to send against them and refuses one that
	// still carries any other media address, whatever RTPEngine reported.
	MediaAddresses []string `json:"media_addresses"`
}

// MaxMediaAddresses bounds RTPEngine.MediaAddresses.
const MaxMediaAddresses = 8

// Trunk is a SIP peer the SBC can send calls to.
type Trunk struct {
	Name      string `json:"name"`
	Host      string `json:"host"` // IP address or hostname
	Port      int    `json:"port"`
	Transport string `json:"transport"` // udp, tcp or tls
	// LocalAddress is the address of this SBC the trunk's messages are sent from: the primary listen address or one of listen.addresses. The default is
	// the primary one. The address family of the trunk is that of this address.
	LocalAddress string `json:"local_address,omitempty"`
	// MediaAddress is the address of the media relay this trunk's media goes through (one of rtpengine.media_addresses, of the family of local_address). The
	// default is the media address of the link the local address is on.
	MediaAddress string `json:"media_address,omitempty"`
	// TLSContext (required when Transport is tls) names the context that verifies the trunk's certificate and supplies the
	// client certificate the SBC presents. TLSServerName is the name sent to the trunk as SNI (default: Host; none for an IP
	// address). The certificate is verified against the context's CA file, and the SBC's script checks that it names
	// this one before a call is routed to the trunk (docs/CONFIG.md, TLS).
	TLSContext    string `json:"tls_context,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	// MediaSecurity is what the SBC offers this trunk for media: "" leaves the offer as the caller sent it, "off" is plain RTP
	// (an SRTP offer is decrypted), "required" is SRTP with SDES keys (a plain offer is encrypted). SDES puts the keys in the
	// SDP, so "required" is only allowed on a TLS trunk.
	MediaSecurity string `json:"media_security,omitempty"`
	// Record has every call this trunk takes recorded at the recording servers (the siprec section), from the moment it is answered.
	Record bool `json:"record,omitempty"`
	// AllowedCodecs are the audio codecs this trunk's calls may use, by their SDP names (PCMU, PCMA, opus): the media relay removes every other audio
	// codec from what the trunk is offered and from what the trunk offers. Video, text, telephone-event, T.140 and comfort noise are not audio codecs
	// of the list and cross as they are. A call that is left with no audio codec is refused (488). Empty: no limit.
	AllowedCodecs []string `json:"allowed_codecs,omitempty"`
	// Sources lists the addresses the trunk sends from, when they differ from Host (a carrier that
	// answers from several addresses, or a hostname trunk). An IP-literal trunk with no Sources
	// is trusted from its own address only. A hostname trunk with none is pinned to the address
	// of the first provisional or final reply it sends, which is weaker: list its Sources.
	Sources []string `json:"sources,omitempty"`
	// Alternates are backup addresses of the same trunk, tried in the order written when the primary (Host and Port) is down
	// (its OPTIONS keep-alive was not answered) or answers a call with 408 or 503, or not at all. Only for a UDP or TCP trunk
	// whose Host is an IP literal; an alternate is an IP literal too. A trunk with alternates is probed with an OPTIONS
	// every 5 s and is marked down after 2 misses.
	Alternates []Alternate `json:"alternates,omitempty"`
	// Distribution says how calls are spread over the trunk's addresses (itself and its alternates): "failover" (the default: the first
	// address that is up, the others in the order written), "round_robin" (each in turn), "weighted" (in proportion to the weights) or
	// "random". Whatever the choice, an address that answers a call with 408 or 503, or not at all, hands the call to another one. Only
	// for a trunk with alternates.
	Distribution string `json:"distribution,omitempty"`
	// Weight is the share of this address (the trunk's own host and port) in a weighted distribution, 1 to 100 (unset is 1). Only for a
	// trunk with alternates.
	Weight int `json:"weight,omitempty"`
	// MaxCalls caps the calls (dialogs, from the INVITE to the end) the SBC holds to this trunk at once; 0 is no cap. A call over
	// the cap is refused with 503 before anything is sent to the trunk, and counted. It is separate from the flood limits
	// (security.limits), which count requests a second.
	MaxCalls int `json:"max_calls,omitempty"`
	// MaxReplayBody is the largest answer (its SDP body, in bytes) that is accepted from this trunk. It is kept for the life of the call, so that a retransmission
	// carries the same media and parts; a larger one is refused (the caller gets no media and its ACK ends the call) and counted as replay_too_large. 0 is the default, MaxReplayBody, which is also the largest body the SBC accepts; a lower
	// value saves shared memory.
	MaxReplayBody int `json:"max_replay_body,omitempty"`
	// EmergencyReserved is how many of MaxCalls only emergency calls may use (the emergency class must be configured): regular
	// calls are refused once MaxCalls minus this many are in use, emergency calls up to MaxCalls.
	EmergencyReserved int `json:"emergency_reserved,omitempty"`
	// Preemption has no effect: no call is ever ended for another (an emergency call goes over MaxCalls instead). It is kept so that an older configuration loads.
	Preemption bool `json:"preemption,omitempty"`
	// MaxCPS limits the rate of new calls to this trunk, in calls a second (a token bucket refilled this many tokens a second, judged
	// in whole seconds); 0 is no limit. A call over the limit is refused with 503 before anything is sent to the trunk, and counted.
	// Emergency calls are never refused by it. It is separate from the flood limits (security.limits), which count requests from
	// a source, and from MaxCalls, which counts calls held at once.
	MaxCPS int `json:"max_cps,omitempty"`
	// CPSBurst is the size of the bucket: how many calls may arrive at once after a quiet time. 0 means MaxCPS; it may not be less
	// than MaxCPS, and it needs MaxCPS.
	CPSBurst int `json:"cps_burst,omitempty"`
	// Redirects is what the SBC does with a 3xx answer to a call from this trunk: "block" (the default) refuses it (the caller gets
	// 502 and never sees the trunk's Contact, which would send the caller to an address the trunk chose), "pass" relays it as it is.
	Redirects string `json:"redirects,omitempty"`
	// Refer is what the SBC does with a REFER (a transfer request) this trunk sends inside a call: "refuse" (the default, 405) or "pass", which forwards it to the other
	// side with its NOTIFY progress, the Refer-To rewritten to the SBC so that the transfer call is a new call under every rule (docs/design/refer.md).
	Refer string `json:"refer,omitempty"`
	// PSAP marks the trunk as a 911 center: on an emergency call it took (it is the callee), its REFER is passed on, and the transfer call is treated as an
	// emergency call by the rate limits (docs/design/refer.md). Needs refer "pass". Never the default.
	PSAP bool `json:"psap,omitempty"`
	// ReferTo is where the Refer-To of a passed REFER from this trunk points: "sbc" (the transfer call comes back and is judged here) or "peer" (the
	// side that receives the REFER performs it). Left out: the SBC, except a psap trunk's transfer of an emergency call, which goes to the peer.
	ReferTo string `json:"refer_to,omitempty"`
	// TransferCodes are the targets a psap trunk may transfer to that count as emergency destinations when the transfer call comes back through the SBC
	// (digits, "*", "#", "+"; X is any digit; a trailing "." one or more).
	TransferCodes []string `json:"transfer_codes,omitempty"`
	// LoSTURIs are the service URIs a LoST answer may name this trunk by (the lost section must be present). No two trunks share one.
	LoSTURIs []string `json:"lost_uris,omitempty"`
	// MSRP lets MSRP sessions go to this trunk through the relay (the msrp section must be present).
	MSRP bool `json:"msrp,omitempty"`
	// MSRPTLSContext makes the MSRP sessions of this trunk MSRPS (TLS): it names the context whose ca_file vouches for the trunk's certificate (the trunk's own,
	// not one the SIP side uses). A trunk that has it takes secure sessions only, and one that has not takes plain sessions only.
	MSRPTLSContext string `json:"msrp_tls_context,omitempty"`
	// EmergencyRequestURI is what a call routed by LoST carries to this trunk: "keep" (the default) leaves the service URN and adds a Route to the
	// trunk, "rewrite" sends sip:911@trunk.
	EmergencyRequestURI string `json:"emergency_request_uri,omitempty"`
	// EmergencyByRules has the calls from this trunk to a number of emergency.numbers follow the routing rules and routes[] instead of a location lookup (the
	// lost section must be present). A call for a service URN has no number and is still routed by location.
	EmergencyByRules bool `json:"emergency_by_rules,omitempty"`
	// MediaSource says from where the media relay takes this trunk's packets: "any" (the default), "learned", "signalled" or "follow" (see mediasource.go).
	MediaSource string `json:"media_source,omitempty"`
	// MediaNetworks are the addresses and networks this trunk's media comes from. When everybody who uses the same media address has them, the firewall opens
	// the media ports of that address to them alone (MediaPeers).
	MediaNetworks []string `json:"media_networks,omitempty"`
	// MediaFromSIP states that the trunk's audio comes from its SIP addresses (host, alternates, sources and proxy sets), so that those are let in at the media
	// ports. A commit needs this or MediaNetworks (MediaUnstated).
	MediaFromSIP bool `json:"media_from_sip_addresses,omitempty"`
	// ProxySets names the proxy sets (trusted.go) whose elements are trusted for this trunk's traffic, beside its own addresses.
	ProxySets []string `json:"proxy_sets,omitempty"`
	// SendToProxySets has calls sent to the elements of the proxy sets too, after the trunk's own addresses (destinations.go). Off by default.
	SendToProxySets bool `json:"send_to_proxy_sets,omitempty"`
}

// Redirect policies.
const (
	RedirectsBlock = "block"
	RedirectsPass  = "pass"
)

// RedirectPolicy is Redirects with its default.
func (t Trunk) RedirectPolicy() string {
	if t.Redirects == RedirectsPass {
		return RedirectsPass
	}
	return RedirectsBlock
}

// Transfer (REFER) policies. ReferHandle, where the SBC places the transfer call itself, is designed and not built.
const (
	// ReferToSBC and ReferToPeer are the values of Trunk.ReferTo.
	ReferToSBC  = "sbc"
	ReferToPeer = "peer"

	maxTransferCodes = 64

	ReferRefuse = "refuse"
	ReferPass   = "pass"
	ReferHandle = "handle"
)

// ReferPolicy is Refer with its default.
func (t Trunk) ReferPolicy() string {
	if t.Refer == ReferPass {
		return ReferPass
	}
	return ReferRefuse
}

// MaxCallsLimit bounds Trunk.MaxCalls.
const MaxCallsLimit = 100000

// The bounds of Trunk.MaxReplayBody. The upper one is the largest body the SDP screening passes (docs/CONFIG.md), and the default.
const (
	MinReplayBody = 8192
	MaxReplayBody = 32000
)

// The bounds of Trunk.MaxCPS and Trunk.CPSBurst.
const (
	MaxCPSLimit      = 10000
	MaxCPSBurstLimit = 100000
)

// Burst is the size of the trunk's call bucket: CPSBurst, or MaxCPS when none is set.
func (t Trunk) Burst() int {
	if t.CPSBurst > 0 {
		return t.CPSBurst
	}
	return t.MaxCPS
}

// Alternate is a backup address of a trunk.
type Alternate struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Weight is this address's share in a weighted distribution, 1 to 100 (unset is 1).
	Weight int `json:"weight,omitempty"`
}

// MaxWeight bounds the weight of an address.
const MaxWeight = 100

// WeightOf is the weight of an address: unset is 1.
func WeightOf(w int) int {
	if w == 0 {
		return 1
	}
	return w
}

// DistributionMode is the trunk's distribution, with the default.
func (t Trunk) DistributionMode() string {
	if t.Distribution == "" {
		return "failover"
	}
	return t.Distribution
}

// MaxSources bounds Trunk.Sources.
const MaxSources = 8

// CheckedAddresses are the addresses of a trunk that has more than one, as the signalling service lists and checks them: the primary first. A trunk with one address
// has none here: it is not checked.
func (t Trunk) CheckedAddresses() []string {
	if len(t.Alternates) == 0 {
		return nil
	}
	uri := func(host string, port int) string {
		return "sip:" + net.JoinHostPort(CanonicalHost(host), strconv.Itoa(port)) + ";transport=" + t.Transport
	}
	out := []string{uri(t.Host, t.Port)}
	for _, a := range t.Alternates {
		out = append(out, uri(a.Host, a.Port))
	}
	return out
}

// MaxAlternates bounds Trunk.Alternates.
const MaxAlternates = 7

// CanonicalHost returns an IP literal in the form Kamailio reports sender addresses in
// (RFC 5952: lower case, zero runs compressed), and any other host unchanged. Comparing
// strings of different forms (FD00:77::30 against fd00:77::30) would never match.
func CanonicalHost(h string) string {
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

// Route sends numbers starting with Prefix to a trunk. Longest prefix wins.
type Route struct {
	Name   string `json:"name"`
	Prefix string `json:"prefix"` // digits only
	Trunk  string `json:"trunk"`
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// usableIP reports whether ip is an address a peer or listener may use. It
// rejects the unspecified and multicast addresses and IPv4-mapped IPv6 forms
// (whose meaning differs between components), and loopback unless allowed.
func usableIP(s string, allowLoopback bool) bool {
	ip := net.ParseIP(s) // rejects IPv6 zones
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if strings.Contains(s, ":") && ip.To4() != nil { // ::ffff:a.b.c.d
		return false
	}
	return allowLoopback || !ip.IsLoopback()
}

// validHost accepts a usable IP address or a DNS hostname. Hostnames whose
// last label is all digits are rejected: resolvers differ on whether "1.2.3"
// or "01.2.3.4" mean an address, so what an admin sees could differ from what
// is dialled.
func validHost(h string, allowLoopback bool) bool {
	if net.ParseIP(h) != nil {
		return usableIP(h, allowLoopback)
	}
	if len(h) > 253 || !hostnameRe.MatchString(h) {
		return false
	}
	labels := strings.Split(h, ".")
	// inet_aton reads a last label of digits ("1.2.3.4", "2130706433") or of the 0x form ("0x7f000001") as an
	// address, so such a name means something else to the resolver than to the person who typed it.
	if last := labels[len(labels)-1]; allDigits(last) || hexNumberRe.MatchString(last) {
		return false
	}
	if !allowLoopback && (strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".localhost")) {
		return false
	}
	return true
}

// isV6 reports whether an IP literal is IPv6. Callers pass validated literals.
func isV6(ip string) bool { return strings.Contains(ip, ":") }

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Validate checks the whole configuration. It returns an error wrapping
// ErrInvalid for the first problem found.
func (c Config) Validate() error {
	if err := c.Listen.validate(); err != nil {
		return err
	}
	if err := c.RTPEngine.validate(); err != nil {
		return err
	}
	// a SIP port inside the relay's range, on an address the relay binds media on, would be taken by one or the other (the relay uses UDP alone)
	for _, a := range c.Listen.All() {
		if !slices.Contains(c.Realms(), a) {
			continue
		}
		if p := c.Listen.UDPPort; p >= MediaPortMin && p <= MediaPortMax {
			return bad("listen port %d is in the relay's media port range %d-%d and %s is also a media address", p, MediaPortMin, MediaPortMax, a)
		}
	}
	// every family the SIP listens on needs a media address of that family: an IPv6 trunk is given the relay's address in the SDP
	v4, v6 := c.Listen.families()
	var m4, m6 bool
	for _, a := range c.RTPEngine.MediaAddresses {
		if isV6(a) {
			m6 = true
		} else {
			m4 = true
		}
	}
	if (v4 && !m4) || (v6 && !m6) {
		return bad("rtpengine media_addresses need an address of every family the listen addresses have")
	}
	// With several SIP addresses and several media addresses of one family, which media address goes with which SIP address is read from the links: without
	// interfaces it is not known (every SIP address of the family would get the first)
	if len(c.Interfaces) == 0 {
		for _, six := range []bool{false, true} {
			sip, med := 0, 0
			for _, a := range c.Listen.All() {
				if isV6(a) == six {
					sip++
				}
			}
			for _, a := range c.RTPEngine.MediaAddresses {
				if isV6(a) == six {
					med++
				}
			}
			if sip > 1 && med > 1 {
				return bad("several listen addresses and several media addresses of one family need interfaces: the media address of each SIP address is the one of its link")
			}
		}
	}
	if err := c.validateInterfaces(); err != nil {
		return err
	}
	if err := c.validateHA(); err != nil {
		return err
	}
	if err := c.Timers.validate(); err != nil {
		return err
	}
	if err := c.Logging.validate(); err != nil {
		return err
	}
	if err := c.Monitoring.validate(); err != nil {
		return err
	}
	if err := c.CDR.validate(); err != nil {
		return err
	}
	if err := c.Security.validate(c.Listen.All()); err != nil {
		return err
	}
	if len(c.Trunks) > MaxTrunks {
		return bad("more than %d trunks", MaxTrunks)
	}
	if len(c.Routes) > MaxRoutes {
		return bad("more than %d routes", MaxRoutes)
	}
	if err := c.validateEmergencyNet(); err != nil {
		return err
	}
	trunks := map[string]bool{}
	for _, t := range c.Trunks {
		if err := t.validate(); err != nil {
			return err
		}
		local := t.Local(c.Listen)
		if t.LocalAddress != "" && !slices.Contains(c.Listen.All(), local) {
			return bad("trunk %q: local_address %s is not a listen address", t.Name, show(t.LocalAddress))
		}
		if v4, v6 := c.Listen.families(); v4 && v6 && net.ParseIP(t.Host) == nil {
			// a name may resolve to either family, and the socket it is called from has one: with listeners of both families a trunk is an IP address
			return bad("trunk %q: with listen addresses of both IPv4 and IPv6 a trunk's host is an IP address (a name may resolve to the other family)", t.Name)
		}
		if len(c.Listen.All()) > 1 && net.ParseIP(t.Host) == nil && len(t.Sources) == 0 {
			// a trunk is believed on the address of its own link, and what a host name resolves to is not known here: it needs sources to be bound to one
			return bad("trunk %q: with several listen addresses a trunk with a host name needs sources (the addresses it may send from)", t.Name)
		}
		if ip := CanonicalHost(t.Host); slices.Contains(c.Listen.All(), ip) && slices.Contains([]int{c.Listen.UDPPort, c.Listen.TCPPort, c.Listen.TLSPort}, t.Port) {
			return bad("trunk %q is the SBC's own listener", t.Name)
		}
		for _, src := range t.Sources {
			if slices.Contains(c.Listen.All(), CanonicalHost(src)) {
				return bad("trunk %q source %q is the SBC's own address", t.Name, src)
			}
		}
		if net.ParseIP(t.Host) != nil && isV6(t.Host) != isV6(local) {
			return bad("trunk %q address family differs from the address it sends from (%s)", t.Name, local)
		}
		for _, src := range t.Sources {
			if isV6(src) != isV6(local) {
				return bad("trunk %q source %q address family differs from the address it sends from (%s)", t.Name, src, local)
			}
		}
		if t.MediaAddress != "" {
			if !slices.Contains(c.Realms(), CanonicalHost(t.MediaAddress)) || net.ParseIP(t.MediaAddress) == nil {
				return bad("trunk %q: media_address %s is not one of rtpengine.media_addresses", t.Name, show(t.MediaAddress))
			}
			if isV6(t.MediaAddress) != isV6(local) {
				return bad("trunk %q: media_address %s is not of the family of the address the trunk is called from", t.Name, show(t.MediaAddress))
			}
		}
		if t.MediaAddress != "" && len(c.Realms()) > 1 && !c.RTPEngine.Local() {
			return bad("trunk %q: media_address needs a relay on this host (a remote relay is configured where it runs, and the names of its interfaces are not ours)", t.Name)
		}
		if err := c.trunkReachable(t, local); err != nil {
			return err
		}
		if m := t.MediaOf(c); m != "" && m != local {
			if err := c.trunkReachableFrom(t, m, "media address"); err != nil {
				return err
			}
		}
		if t.EmergencyReserved > 0 && c.Emergency == nil {
			return bad("trunk %q: emergency_reserved needs the emergency class (an emergency section)", t.Name)
		}
		if t.Preemption && (c.Emergency == nil || t.MaxCalls <= 0) {
			return bad("trunk %q: preemption needs max_calls and the emergency class (an emergency section)", t.Name)
		}
		for _, a := range t.Alternates {
			if isV6(a.Host) != isV6(local) {
				return bad("trunk %q alternate %q address family differs from the address it sends from (%s)", t.Name, a.Host, local)
			}
			// An address that is one of the SBC's own listeners would send the trunk's calls back into the SBC.
			if slices.Contains(c.Listen.All(), CanonicalHost(a.Host)) && (a.Port == c.Listen.UDPPort || a.Port == c.Listen.TCPPort || a.Port == c.Listen.TLSPort) {
				return bad("trunk %q alternate %s:%d is the SBC's own listener", t.Name, a.Host, a.Port)
			}
		}
		if trunks[t.Name] {
			return bad("duplicate trunk name %q", t.Name)
		}
		trunks[t.Name] = true
	}
	if err := c.validateProxySets(); err != nil {
		return err
	}
	if err := c.validateProxyDestinations(); err != nil {
		return err
	}
	if err := c.validateMediaLinks(); err != nil {
		return err
	}
	if err := c.validateMediaSource(); err != nil {
		return err
	}
	if err := c.validateCodecs(); err != nil {
		return err
	}
	if err := c.validateTLS(); err != nil {
		return err
	}
	if err := c.validateClassification(); err != nil {
		return err
	}
	if err := c.validateEmergency(); err != nil {
		return err
	}
	if err := c.validateLoST(); err != nil {
		return err
	}
	if err := c.validateMSRP(); err != nil {
		return err
	}
	if err := c.validateSIPREC(); err != nil {
		return err
	}
	if err := c.validateI3Logging(); err != nil {
		return err
	}
	if err := c.validateCapture(); err != nil {
		return err
	}
	if err := c.validateTopologyHiding(); err != nil {
		return err
	}
	if err := c.validateSNMP(); err != nil {
		return err
	}
	names, prefixes := map[string]bool{}, map[string]bool{}
	for _, r := range c.Routes {
		if err := r.validate(); err != nil {
			return err
		}
		if !trunks[r.Trunk] {
			return bad("route %q refers to unknown trunk %q", r.Name, r.Trunk)
		}
		if names[r.Name] {
			return bad("duplicate route name %q", r.Name)
		}
		if prefixes[r.Prefix] {
			return bad("duplicate route prefix %q", r.Prefix)
		}
		names[r.Name], prefixes[r.Prefix] = true, true
	}
	if err := c.validateRouting(); err != nil {
		return err
	}
	return c.validateNumberRules()
}

func (l Listen) validate() error {
	if !usableIP(l.Address, true) {
		return bad("listen address must be a specific unicast IP address")
	}
	for _, p := range []int{l.UDPPort, l.TCPPort, l.TLSPort} {
		if p != 0 && !validPort(p) {
			return bad("listen port %d out of range", p)
		}
		if p >= EphemeralPortMin && p <= EphemeralPortMax {
			return bad("listen port %d is in the kernel's ephemeral port range %d-%d: an outgoing connection could take it before the service binds it", p, EphemeralPortMin, EphemeralPortMax)
		}
	}
	if l.UDPPort == 0 && l.TCPPort == 0 && l.TLSPort == 0 {
		return bad("at least one listen port is required")
	}
	if len(l.Addresses) > MaxListenAddresses {
		return bad("more than %d listen addresses", MaxListenAddresses)
	}
	seen := map[string]bool{CanonicalHost(l.Address): true}
	for _, a := range l.Addresses {
		if net.ParseIP(a) == nil || !usableIP(a, true) || net.ParseIP(a).IsLinkLocalUnicast() {
			return bad("listen address %s must be a specific unicast IP address", show(a))
		}
		if seen[CanonicalHost(a)] {
			return bad("listen address %s is listed twice", show(a))
		}
		seen[CanonicalHost(a)] = true
	}
	return nil
}

// validate accepts only the canonical form udp:HOST:PORT with an IPv4 address
// or hostname. Other forms (tcp, bracketed IPv6) are accepted by Validate-style
// parsers but ignored by Kamailio's rtpengine module, which would then run
// without a media relay, so they are rejected here.
func (r RTPEngine) validate() error {
	rest, ok := strings.CutPrefix(r.Socket, "udp:")
	if !ok {
		return bad("rtpengine socket must be udp:HOST:PORT")
	}
	i := strings.LastIndex(rest, ":")
	if i < 0 {
		return bad("rtpengine socket must be udp:HOST:PORT")
	}
	host, port := rest[:i], rest[i+1:]
	if strings.Contains(host, ":") || !validHost(host, true) {
		return bad("rtpengine socket host must be an IPv4 address or hostname")
	}
	p, err := strconv.Atoi(port)
	if err != nil || !validPort(p) || strconv.Itoa(p) != port {
		return bad("rtpengine socket port is invalid")
	}
	if n := len(r.MediaAddresses); n == 0 || n > MaxMediaAddresses {
		return bad("rtpengine media_addresses needs 1 to %d addresses", MaxMediaAddresses)
	}
	seen := map[string]bool{}
	for _, a := range r.MediaAddresses {
		ip := net.ParseIP(a)
		if ip == nil || a != strings.TrimSpace(a) || ip.IsUnspecified() || ip.IsMulticast() || (ip.To4() != nil && strings.Contains(a, ":")) {
			return bad("rtpengine media address %q must be a specific unicast IP literal", a)
		}
		if seen[ip.String()] {
			return bad("rtpengine media address %q is listed twice", a)
		}
		seen[ip.String()] = true
	}
	return nil
}

func (t Trunk) validate() error {
	switch {
	case !nameRe.MatchString(t.Name):
		return bad("trunk name %q must match %s", t.Name, nameRe)
	case !validHost(t.Host, false):
		return bad("trunk %q host is invalid", t.Name)
	case !validPort(t.Port):
		return bad("trunk %q port is out of range", t.Name)
	case t.Transport != "udp" && t.Transport != "tcp" && t.Transport != "tls":
		return bad("trunk %q transport must be udp, tcp or tls", t.Name)
	case len(t.Sources) > MaxSources:
		return bad("trunk %q has more than %d sources", t.Name, MaxSources)
	}
	if err := t.validateAlternates(); err != nil {
		return err
	}
	if t.Redirects != "" && t.Redirects != RedirectsBlock && t.Redirects != RedirectsPass {
		return bad("trunk %q redirects must be %q or %q", t.Name, RedirectsBlock, RedirectsPass)
	}
	switch t.Refer {
	case "", ReferRefuse, ReferPass:
	case ReferHandle:
		return bad("trunk %q refer %q is not available in this release (use %q or %q)", t.Name, ReferHandle, ReferRefuse, ReferPass)
	default:
		return bad("trunk %q refer must be %q or %q", t.Name, ReferRefuse, ReferPass)
	}
	if t.PSAP && t.Refer != ReferPass {
		return bad("trunk %q psap needs refer %q", t.Name, ReferPass)
	}
	switch t.ReferTo {
	case "":
	case ReferToSBC, ReferToPeer:
		if t.Refer != ReferPass {
			return bad("trunk %q refer_to needs refer %q", t.Name, ReferPass)
		}
	default:
		return bad("trunk %q refer_to %q: want %q or %q", t.Name, t.ReferTo, ReferToSBC, ReferToPeer)
	}
	if len(t.TransferCodes) > 0 && !t.PSAP {
		return bad("trunk %q transfer_codes need psap", t.Name)
	}
	if len(t.TransferCodes) > maxTransferCodes {
		return bad("trunk %q transfer_codes: more than %d", t.Name, maxTransferCodes)
	}
	for _, code := range t.TransferCodes {
		if len(code) > 32 || !transferCodeRe.MatchString(code) {
			return bad("trunk %q transfer_codes %q: digits, *, #, + and X (any digit), a trailing . only after one of the first four", t.Name, code)
		}
	}
	switch {
	case t.MaxReplayBody != 0 && (t.MaxReplayBody < MinReplayBody || t.MaxReplayBody > MaxReplayBody):
		return bad("trunk %q max_replay_body must be 0 (%d) or %d to %d", t.Name, MaxReplayBody, MinReplayBody, MaxReplayBody)
	case t.MaxCalls < 0 || t.MaxCalls > MaxCallsLimit:
		return bad("trunk %q max_calls must be 0 (no cap) to %d", t.Name, MaxCallsLimit)
	case t.EmergencyReserved < 0 || t.EmergencyReserved > t.MaxCalls:
		return bad("trunk %q emergency_reserved must be 0 to max_calls (and needs max_calls)", t.Name)
	case t.MaxCPS < 0 || t.MaxCPS > MaxCPSLimit:
		return bad("trunk %q max_cps must be 0 (no limit) to %d", t.Name, MaxCPSLimit)
	case t.CPSBurst != 0 && t.MaxCPS == 0:
		return bad("trunk %q cps_burst needs max_cps", t.Name)
	case t.CPSBurst < 0 || t.CPSBurst > MaxCPSBurstLimit:
		return bad("trunk %q cps_burst must be 0 (the rate) to %d", t.Name, MaxCPSBurstLimit)
	case t.CPSBurst != 0 && t.CPSBurst < t.MaxCPS:
		return bad("trunk %q cps_burst must be at least max_cps (a bucket smaller than the rate would cap the rate)", t.Name)
	}
	seen := map[string]bool{}
	for _, src := range t.Sources {
		if net.ParseIP(src) == nil || !usableIP(src, false) {
			return bad("trunk %q source %q must be a specific, non-loopback IP address", t.Name, src)
		}
		if c := CanonicalHost(src); seen[c] {
			return bad("trunk %q lists source %q twice", t.Name, src)
		} else {
			seen[c] = true
		}
	}
	return nil
}

func (t Trunk) validateAlternates() error {
	switch t.Distribution {
	case "", "failover", "round_robin", "weighted", "random":
	default:
		return bad("trunk %q: distribution must be failover, round_robin, weighted or random", t.Name)
	}
	if t.Weight < 0 || t.Weight > MaxWeight {
		return bad("trunk %q: weight must be 1 to %d", t.Name, MaxWeight)
	}
	if t.DistributionMode() != "weighted" && (t.Weight != 0 || t.anyAlternateWeight()) {
		return bad("trunk %q: a weight counts only with distribution weighted", t.Name)
	}
	if len(t.Alternates) == 0 {
		if t.Distribution != "" && t.Distribution != "failover" || t.Weight != 0 {
			return bad("trunk %q: a distribution or a weight needs alternates (a trunk with one address has nothing to spread calls over)", t.Name)
		}
		return nil
	}
	switch {
	case t.Transport == "tls" && t.TLSName() == "":
		return bad("trunk %q: alternates on a TLS trunk need tls_server_name, a host name that the certificate of every address names (each address is probed and its certificate checked against it)", t.Name)
	case len(t.Alternates) > MaxAlternates:
		return bad("trunk %q has more than %d alternates", t.Name, MaxAlternates)
	case net.ParseIP(t.Host) == nil:
		return bad("trunk %q: a trunk with alternates needs its host as an IP address", t.Name)
	}
	seen := map[string]bool{net.JoinHostPort(CanonicalHost(t.Host), strconv.Itoa(t.Port)): true}
	for _, a := range t.Alternates {
		if net.ParseIP(a.Host) == nil || !usableIP(a.Host, false) {
			return bad("trunk %q alternate %q must be a specific, non-loopback IP address", t.Name, a.Host)
		}
		if !validPort(a.Port) {
			return bad("trunk %q alternate %q port is out of range", t.Name, a.Host)
		}
		if a.Weight < 0 || a.Weight > MaxWeight {
			return bad("trunk %q alternate %q: weight must be 1 to %d", t.Name, a.Host, MaxWeight)
		}
		k := net.JoinHostPort(CanonicalHost(a.Host), strconv.Itoa(a.Port))
		if seen[k] {
			return bad("trunk %q lists %s twice (or an alternate equals the primary)", t.Name, k)
		}
		seen[k] = true
	}
	if t.DistributionMode() == "weighted" {
		// The dispatcher gives each address a share of 100 slots, rounded down: an address whose weight is under a hundredth of the
		// sum gets none and would never be sent a new call.
		sum := WeightOf(t.Weight)
		for _, a := range t.Alternates {
			sum += WeightOf(a.Weight)
		}
		if WeightOf(t.Weight)*100 < sum {
			return bad("trunk %q: the weight of its own address is under 1/100 of the sum of the weights, so it would never get a call: raise it, or lower the others", t.Name)
		}
		for _, a := range t.Alternates {
			if WeightOf(a.Weight)*100 < sum {
				return bad("trunk %q: the weight of alternate %q is under 1/100 of the sum of the weights, so it would never get a call: raise it, or lower the others", t.Name, a.Host)
			}
		}
	}
	return nil
}

func (t Trunk) anyAlternateWeight() bool {
	for _, a := range t.Alternates {
		if a.Weight != 0 {
			return true
		}
	}
	return false
}

func (r Route) validate() error {
	switch {
	case !nameRe.MatchString(r.Name):
		return bad("route name %q must match %s", r.Name, nameRe)
	case !prefixRe.MatchString(r.Prefix):
		return bad("route %q prefix must be 1-32 digits", r.Name)
	}
	return nil
}

// ---- source ACL and flood limits ---------------------------------------------------

// MaxAllowedSources bounds Security.AllowedSources (each is a test on every initial request, and the generated
// config must still fit the parser's private memory).
const MaxAllowedSources = 64

// Security is the source ACL and the flood limits. The zero value is safe: only trunk addresses may
// send initial INVITEs, and the default limits apply.
type Security struct {
	// AllowedSources lists who may send initial INVITEs besides the trunks (a trunk is trusted by its own
	// address or, for a host name, by what the name resolves to): the PSAPs, gateways and CPE that call this
	// SBC, as an IP address, a CIDR of any width (0.0.0.0/0 and ::/0 mean "anyone", the operator's choice) or a
	// host name. With no trunk and no entry here every initial INVITE is refused (403); a refused INVITE counts
	// against its source's flood limit.
	AllowedSources []string `json:"allowed_sources,omitempty"`
	Limits         Limits   `json:"limits"`
	// AllowClearSRTPKeys lets SDES keys cross a signalling that is not encrypted: by default an SDP with a key line from a caller on UDP or TCP is refused, and
	// the SBC offers plain RTP toward a caller or a trunk on such a transport. Only for a lab or a load test (the load generator measures SRTP over UDP); the keys
	// can be read on the wire.
	AllowClearSRTPKeys bool `json:"allow_clear_srtp_keys,omitempty"`
	// MediaSource and MediaNetworks are what a trunk's fields of the same names are, for the calls that come in from a source that is no trunk.
	MediaSource   string   `json:"media_source,omitempty"`
	MediaNetworks []string `json:"media_networks,omitempty"`
	// MediaFromSIP is that of a trunk, for them: their audio comes from the allowed sources and those of the allow rules.
	MediaFromSIP bool `json:"media_from_sip_addresses,omitempty"`
}

// Limits are per-second request limits and capacity settings. A zero value means the default.
type Limits struct {
	// UnknownInvitePerSec is how many initial requests a source that is neither a trunk nor allowed may
	// send per second before it is banned (silently dropped) for BanSeconds.
	UnknownInvitePerSec int `json:"unknown_invite_per_sec"`
	// TrustedInvitePerSec is how many initial INVITEs one trusted source may send per second before the
	// excess is answered 503 with Retry-After. A trusted source is never banned.
	TrustedInvitePerSec int `json:"trusted_invite_per_sec"`
	// GlobalInvitePerSec caps initial INVITEs from all sources together; the excess gets 503.
	GlobalInvitePerSec int `json:"global_invite_per_sec"`
	// BanSeconds is how long an unknown source that exceeded its limit is ignored.
	BanSeconds int `json:"ban_seconds"`
	// TCPPerSource is Kamailio's tcp_accept_iplimit: connections from one address. It applies to every
	// address, trunks included, because the core has no exemption list.
	TCPPerSource int `json:"tcp_per_source"`
	// SharedMemoryMB is Kamailio's shared memory (-m): call slots, transactions, dialogs, counters.
	SharedMemoryMB int `json:"shared_memory_mb"`
	// MaxRefersPerCall is how many REFERs of one call are passed on; the next is refused (403) and the call goes on. Trunks with refer "pass" only.
	MaxRefersPerCall int `json:"max_refers_per_call,omitempty"`
}

// Limit defaults and bounds.
const (
	DefaultUnknownInvite = 5
	DefaultTrustedInvite = 50
	DefaultGlobalInvite  = 200
	DefaultBanSeconds    = 60
	DefaultTCPPerSource  = 64
	DefaultSharedMemory  = 256
	DefaultMaxRefers     = 10
	MaxMaxRefers         = 100
)

func orDefault(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// UnknownInvite returns the per-second limit for an unknown source, applying the default.
func (l Limits) UnknownInvite() int { return orDefault(l.UnknownInvitePerSec, DefaultUnknownInvite) }

// TrustedInvite returns the per-second limit for a trusted source, applying the default.
func (l Limits) TrustedInvite() int { return orDefault(l.TrustedInvitePerSec, DefaultTrustedInvite) }

// GlobalInvite returns the per-second limit for all sources together, applying the default.
func (l Limits) GlobalInvite() int { return orDefault(l.GlobalInvitePerSec, DefaultGlobalInvite) }

// Ban returns the ban length in seconds, applying the default.
func (l Limits) Ban() int { return orDefault(l.BanSeconds, DefaultBanSeconds) }

// TCPLimit returns the TCP connection limit per address, applying the default.
func (l Limits) TCPLimit() int { return orDefault(l.TCPPerSource, DefaultTCPPerSource) }

// SharedMemory returns the shared memory size in megabytes, applying the default.
func (l Limits) SharedMemory() int { return orDefault(l.SharedMemoryMB, DefaultSharedMemory) }

// MaxRefers returns how many REFERs of one call are passed on, applying the default.
func (l Limits) MaxRefers() int { return orDefault(l.MaxRefersPerCall, DefaultMaxRefers) }

func inRange(v, lo, hi int) bool { return v >= lo && v <= hi }

func (l Limits) validate() error {
	switch {
	case l.UnknownInvitePerSec < 0 || !inRange(l.UnknownInvite(), 1, 1000):
		return bad("unknown_invite_per_sec must be 1-1000")
	case l.TrustedInvitePerSec < 0 || !inRange(l.TrustedInvite(), 1, 10000):
		return bad("trusted_invite_per_sec must be 1-10000")
	case l.GlobalInvitePerSec < 0 || !inRange(l.GlobalInvite(), 1, 100000):
		return bad("global_invite_per_sec must be 1-100000")
	case l.BanSeconds < 0 || !inRange(l.Ban(), 10, 600):
		return bad("ban_seconds must be 10-600")
	case l.TCPPerSource < 0 || !inRange(l.TCPLimit(), 4, 4096):
		return bad("tcp_per_source must be 4-4096")
	case l.SharedMemoryMB < 0 || !inRange(l.SharedMemory(), 64, 8192):
		return bad("shared_memory_mb must be 64-8192")
	case l.MaxRefersPerCall < 0 || !inRange(l.MaxRefers(), 1, MaxMaxRefers):
		return bad("max_refers_per_call must be 1-%d", MaxMaxRefers)
	case l.TrustedInvite() < l.UnknownInvite():
		return bad("trusted_invite_per_sec must not be below unknown_invite_per_sec")
	case l.GlobalInvite() < l.TrustedInvite():
		return bad("global_invite_per_sec must not be below trusted_invite_per_sec")
	}
	return nil
}

// parseSource classifies an allowed-source entry: an IP address or CIDR (returned as a canonical network, a
// single address as /32 or /128) or a host name (returned lower-cased). The operator decides how wide the
// list is: a /8, even 0.0.0.0/0 is accepted, but a CIDR must be written with its host bits clear (10.1.2.3/8
// is a typo, not a choice) and an address must be one Kamailio can report (no multicast, no IPv4-mapped IPv6
// form, no zone id).
func parseSource(s string) (*net.IPNet, string, error) {
	if s != strings.TrimSpace(s) || s == "" {
		return nil, "", bad("allowed source %q is empty or has white space", s)
	}
	addr, mask, found := strings.Cut(s, "/")
	ip := net.ParseIP(addr)
	if ip == nil {
		if found || !validHost(s, true) {
			return nil, "", bad("allowed source %q must be an IP address, a CIDR or a host name", s)
		}
		return nil, strings.ToLower(s), nil
	}
	v6 := isV6(addr)
	bits := 32
	if v6 {
		bits = 128
	}
	ones := bits
	if found {
		n, err := strconv.Atoi(mask)
		if err != nil || strconv.Itoa(n) != mask || n < 0 || n > bits {
			return nil, "", bad("allowed source %q has a bad prefix length", s)
		}
		ones = n
	}
	// 0.0.0.0/0 and ::/0 ("accept from anywhere") are a choice an operator may make; any other use of the
	// unspecified address, and multicast and v4-mapped forms, are not an address a packet can come from.
	if ip.IsUnspecified() {
		if ones != 0 {
			return nil, "", bad("allowed source %q: the unspecified address is valid only as /0", s)
		}
	} else if !usableIP(addr, true) {
		return nil, "", bad("allowed source %q must be a unicast IP address or CIDR", s)
	}
	if v6 {
		ip = ip.To16()
	} else {
		ip = ip.To4()
	}
	n := &net.IPNet{IP: ip, Mask: net.CIDRMask(ones, bits)}
	if !n.IP.Equal(ip.Mask(n.Mask)) {
		return nil, "", bad("allowed source %q has host bits set", s)
	}
	return n, "", nil
}

// Canonical returns the allowed networks as CIDRs in the form Kamailio reports addresses in (a single address
// becomes /32 or /128). Host names are not included: see Hosts. Call it on a validated configuration.
func (s Security) Canonical() []string {
	out := make([]string, 0, len(s.AllowedSources))
	for _, a := range s.AllowedSources {
		if n, _, err := parseSource(a); err == nil && n != nil {
			out = append(out, n.String())
		}
	}
	return out
}

// Hosts returns the allowed host names, lower-cased. A packet is accepted when its source address is one the
// name resolves to. Call it on a validated configuration.
func (s Security) Hosts() []string {
	var out []string
	for _, a := range s.AllowedSources {
		if _, h, err := parseSource(a); err == nil && h != "" {
			out = append(out, h)
		}
	}
	return out
}

func (s Security) validate(listeners []string) error {
	if len(s.AllowedSources) > MaxAllowedSources {
		return bad("more than %d allowed sources", MaxAllowedSources)
	}
	seen := map[string]bool{}
	for _, a := range s.AllowedSources {
		n, host, err := parseSource(a)
		if err != nil {
			return err
		}
		key := host
		if n != nil {
			if !slices.ContainsFunc(listeners, func(l string) bool { return isV6(l) == isV6(n.IP.String()) }) {
				return bad("allowed source %q is of an address family no listener has", a)
			}
			key = n.String()
		}
		if seen[key] {
			return bad("allowed source %q is listed twice", a)
		}
		seen[key] = true
	}
	return s.Limits.validate()
}

// MaxConfigBytes bounds a configuration document read by Parse.
const MaxConfigBytes = 1 << 20

// Parse decodes one configuration document. It is strict on purpose: a field it does not know (a typo in
// `allowed_sources` would otherwise silently leave the ACL empty), a key given twice (encoding/json keeps the
// last, and matches names without regard to case, so `Allowed_Sources` after `allowed_sources` would
// silently replace it), a null or non-object document, a second document, trailing data and anything over
// MaxConfigBytes are refused. It does not call Validate; the renderer does.
func Parse(r io.Reader) (Config, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))
	if err != nil {
		return Config{}, bad("reading the configuration: %v", err)
	}
	if len(raw) > MaxConfigBytes {
		return Config{}, bad("the configuration is larger than %d bytes", MaxConfigBytes)
	}
	if err := checkKeys(raw); err != nil {
		return Config{}, bad("%v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, bad("%v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Config{}, bad("data after the configuration document")
	}
	return c, nil
}

// CheckKeys is checkKeys for a caller that decodes the document itself (the management API): the same refusal of a key given twice.
func CheckKeys(raw []byte) error { return checkKeys(raw) }

// checkKeys refuses a document whose top level is not an object, and any object with a key that appears
// twice (compared the way encoding/json matches field names: bytes.EqualFold, i.e. Unicode simple folding, under which
// the long s and the Kelvin sign equal s and k).
func checkKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("the configuration must be a JSON object")
	}
	return scanObject(dec, 1)
}

// maxDepth bounds how deeply a document may nest, so a hostile one cannot exhaust the stack.
const maxDepth = 16

// scanObject reads the members of an object whose opening brace was consumed.
func scanObject(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errors.New("the configuration nests too deeply")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		lower := foldKey(key)
		if seen[lower] {
			return fmt.Errorf("duplicate key %q", key)
		}
		seen[lower] = true
		if err := scanValue(dec, depth); err != nil {
			return err
		}
	}
	_, err := dec.Token() // the closing brace
	return err
}

// scanValue consumes one value, checking the objects inside it.
func scanValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		return scanObject(dec, depth+1)
	case json.Delim('['):
		if depth+1 > maxDepth {
			return errors.New("the configuration nests too deeply")
		}
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

// foldKey maps every rune to the smallest rune of its simple-folding orbit, so two keys have the same result
// exactly when bytes.EqualFold says they are equal (strings.ToLower does not: it keeps the long s apart from s).
func foldKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// Emergency settings (the emergency class, a paid feature). An initial INVITE from an eligible address that
// carries an emergency marker (a urn:service:sos Request-URI, a Resource-Priority namespace of esnet or
// emergency, "Priority: emergency", or one of Numbers as the Request-URI user) is exempt from the per-source and
// global INVITE limits and has a cap of its own. The section being present turns the class on.
type Emergency struct {
	// Numbers are Request-URI users that count as emergency calls (for example "911"): up to 16, digits only.
	Numbers []string `json:"numbers,omitempty"`
	// MaxInvitePerSec caps all emergency INVITEs together (default 500, 1 to 10000): the physical bound that keeps
	// the exemption from being abused with a stolen trunk address.
	MaxInvitePerSec int `json:"max_invite_per_sec,omitempty"`
	// MaxPerSourcePerSec caps the emergency INVITEs of one source address (default half of MaxInvitePerSec, at
	// least 1), so a single eligible source cannot use up the cap of every other trunk.
	MaxPerSourcePerSec int `json:"max_invite_per_source_per_sec,omitempty"`
	// TrustedFrom says whose markers are honoured: "trunks" (default) or "trunks_and_allowed", which also honours
	// the allowed IP addresses and CIDRs (a wide range then lets anyone in it bypass the limits). Only addresses
	// written in the configuration are ever eligible, never an address a DNS name resolved to.
	TrustedFrom string `json:"trusted_from,omitempty"`
}

// Emergency defaults and bounds.
const (
	DefaultEmergencyMax = 500
	MaxEmergencyMax     = 10000
	MaxEmergencyNumbers = 16
	// In trunks_and_allowed mode every allowed range may mark calls, so a range wider than this is refused.
	MinEmergencyPrefix4           = 24
	MinEmergencyPrefix6           = 48
	EmergencyFromTrunks           = "trunks"
	EmergencyFromTrunksAndAllowed = "trunks_and_allowed"
)

// Max returns the cap on emergency INVITEs per second.
func (e Emergency) Max() int { return orDefault(e.MaxInvitePerSec, DefaultEmergencyMax) }

// PerSource returns the cap on emergency INVITEs per second from one source address.
func (e Emergency) PerSource() int {
	if e.MaxPerSourcePerSec > 0 {
		return e.MaxPerSourcePerSec
	}
	return max(1, e.Max()/2)
}

// Mode returns whose markers are honoured.
func (e Emergency) Mode() string {
	if e.TrustedFrom == "" {
		return EmergencyFromTrunks
	}
	return e.TrustedFrom
}

var emergencyNumberRe = regexp.MustCompile(`^[0-9]{1,16}$`)

func (c Config) validateEmergency() error {
	e := c.Emergency
	if e == nil {
		return nil
	}
	if len(e.Numbers) > MaxEmergencyNumbers {
		return bad("more than %d emergency numbers", MaxEmergencyNumbers)
	}
	seen := map[string]bool{}
	for _, n := range e.Numbers {
		if !emergencyNumberRe.MatchString(n) {
			return bad("emergency number %q must be 1 to 16 digits", n)
		}
		if seen[n] {
			return bad("duplicate emergency number %q", n)
		}
		seen[n] = true
	}
	if e.MaxInvitePerSec < 0 || e.MaxInvitePerSec > MaxEmergencyMax {
		return bad("emergency max_invite_per_sec must be between 1 and %d", MaxEmergencyMax)
	}
	if e.MaxPerSourcePerSec < 0 || e.MaxPerSourcePerSec > e.Max() {
		return bad("emergency max_invite_per_source_per_sec must be between 1 and the cap (%d)", e.Max())
	}
	if e.Mode() != EmergencyFromTrunks && e.Mode() != EmergencyFromTrunksAndAllowed {
		return bad("emergency trusted_from must be %q or %q", EmergencyFromTrunks, EmergencyFromTrunksAndAllowed)
	}
	if e.Mode() == EmergencyFromTrunksAndAllowed {
		for _, a := range c.Security.Canonical() {
			if _, n, err := net.ParseCIDR(a); err == nil {
				ones, bits := n.Mask.Size()
				if (bits == 32 && ones < MinEmergencyPrefix4) || (bits == 128 && ones < MinEmergencyPrefix6) {
					return bad("allowed range %s is too wide to take emergency markers from: use a prefix of at least /%d (IPv4) or /%d (IPv6), or list the trunk",
						a, MinEmergencyPrefix4, MinEmergencyPrefix6)
				}
			}
		}
	}
	if len(c.EmergencySources()) == 0 {
		return bad("the emergency class needs an address written in the configuration to take markers from: a trunk with an IP address or sources"+
			" (or, with trusted_from %q, an allowed IP address or CIDR); an address a host name resolves to is never eligible", EmergencyFromTrunksAndAllowed)
	}
	return nil
}

// EmergencySources lists the addresses whose emergency markers are honoured: the static addresses of the trunks
// (their sources, or the IP address of the trunk itself) and, with trusted_from "trunks_and_allowed", the allowed
// IP addresses and CIDRs in canonical form. Host names are never eligible. It is empty when the class is off.
func (c Config) EmergencySources() []string {
	if c.Emergency == nil {
		return nil
	}
	return c.Plan().EmergencySources()
}

// StaticAddresses are the addresses of the trunk written in the configuration, in canonical form: its sources,
// or its own address when that is an IP literal. A host name trunk without sources has none.
func (t Trunk) StaticAddresses() []string {
	var out []string
	for _, s := range t.Sources {
		out = append(out, CanonicalHost(s))
	}
	if len(out) == 0 && net.ParseIP(t.Host) != nil {
		out = append(out, CanonicalHost(t.Host))
	}
	// An alternate answers from its own address: it is always a source.
	for _, a := range t.Alternates {
		c := CanonicalHost(a.Host)
		dup := false
		for _, o := range out {
			dup = dup || o == c
		}
		if !dup {
			out = append(out, c)
		}
	}
	return out
}

// Local says whether the media relay is this host's own service (its ng socket is on the loopback).
func (r RTPEngine) Local() bool {
	rest, _ := strings.CutPrefix(r.Socket, "udp:")
	host, _, _ := strings.Cut(rest, ":")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil && ip.IsLoopback()
}
