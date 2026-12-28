// SPDX-License-Identifier: AGPL-3.0-only

package config

// fieldDoc is what the editor shows for one field of the document.
type fieldDoc struct {
	Help    string   // what the field is for, in plain words
	Example string   // a realistic value, as JSON
	Choices []string // the values it may take
	Multi   bool     // a list field whose entries are picked from Choices
}

// AudioCodecs are the audio codecs the allowed_codecs picker offers (SDP names).
var AudioCodecs = []string{"PCMU", "PCMA", "G722", "G729", "opus", "AMR", "AMR-WB", "GSM", "iLBC", "speex", "EVS"}

// fieldDocs is keyed by the path of the field: names joined by dots, with [] after a list (trunks[].name).
var fieldDocs = map[string]fieldDoc{
	"listen": {
		Help:    "Where the SBC accepts SIP signalling: the address it listens on and advertises, and the UDP, TCP and TLS ports. At least one port must be non-zero.",
		Example: `{"address": "203.0.113.10", "udp_port": 5060, "tcp_port": 5060, "tls_port": 5061, "tls_context": "sip-tls"}`,
	},
	"listen.address": {
		Help:    "The IP address the SIP listeners are opened on and that the SBC advertises in its messages. It must be a specific unicast address (not 0.0.0.0, multicast or a name). In a high-availability pair it is a virtual address of the pair.",
		Example: `"203.0.113.10"`,
	},
	"listen.addresses": {
		Help:    "More addresses the SIP listeners are opened on, with the same ports: another service link or the other address family (IPv4/IPv6). These are NOT an allow-list of who may call in; that is security.allowed_sources. Up to 7; a trunk sends from the one its local_address names.",
		Example: `["2001:db8::10"]`,
	},
	"listen.udp_port": {
		Help:    "The UDP port for SIP. 0 turns UDP off. It may not fall in the kernel's ephemeral range 10000-16383 or, on a media address, in the relay's media range 16384-65535.",
		Example: `5060`,
	},
	"listen.tcp_port": {
		Help:    "The TCP port for SIP. 0 turns TCP off. It may not fall in the kernel's ephemeral range 10000-16383.",
		Example: `5060`,
	},
	"listen.tls_port": {
		Help:    "The TLS port for SIP (usually 5061). 0 turns TLS off. Needs tls_context, and TLS trunks need it too, because the SBC opens its outgoing TLS connections from this listener.",
		Example: `5061`,
	},
	"listen.tls_context": {
		Help:    "The name of the TLS context (see tls_contexts) whose certificate the TLS listener presents. Required when tls_port is set, and not allowed when it is 0.",
		Example: `"sip-tls"`,
	},
	"rtpengine": {
		Help:    "The media relay (RTPEngine) that carries the audio and video of calls: where the SBC's signalling reaches it and which addresses it sends media from.",
		Example: `{"socket": "udp:127.0.0.1:22222", "media_addresses": ["203.0.113.10"]}`,
	},
	"rtpengine.socket": {
		Help:    "Where the SBC's signalling talks to the media relay (the ng protocol, written udp:HOST:PORT). The packaged default udp:127.0.0.1:22222 is right for a normal install. It is configurable because the relay may run on another host or on a different port: with a loopback address the SBC writes and restarts the relay's own configuration; with any other host the relay is configured where it runs. Change it only for a remote relay or a port clash.",
		Example: `"udp:127.0.0.1:22222"`,
	},
	"rtpengine.media_addresses": {
		Help:    "The addresses the relay sends and receives media on (1 to 8, specific unicast IP addresses). They appear in the SDP of every call, and the SBC refuses an SDP that carries any other media address. Every address family the SIP listeners use needs one here.",
		Example: `["203.0.113.10"]`,
	},
	"trunks": {
		Help:    "The SIP peers the SBC sends calls to and trusts calls from: carriers, PSAPs, PBXes. Up to 1000. Calls to a trunk are chosen by routes or routing rules.",
		Example: `[{"name": "carrier-a", "host": "198.51.100.20", "port": 5060, "transport": "udp", "media_from_sip_addresses": true}]`,
	},
	"trunks[].name": {
		Help:    "The trunk's name, used by routes, routing rules and alarms. Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"carrier-a"`,
	},
	"trunks[].host": {
		Help:    "The trunk's IP address or host name. A trunk with alternates needs an IP address; a host name trunk needs sources when the SBC has several listen addresses. Loopback and the SBC's own listener are refused.",
		Example: `"198.51.100.20"`,
	},
	"trunks[].port": {
		Help:    "The port the trunk receives SIP on, 1 to 65535.",
		Example: `5060`,
	},
	"trunks[].transport": {
		Help:    "How the SBC talks to the trunk: udp, tcp, or tls (encrypted; needs tls_context and the TLS listener).",
		Example: `"udp"`,
		Choices: []string{"udp", "tcp", "tls"},
	},
	"trunks[].local_address": {
		Help:    "The address of this SBC that the trunk's messages are sent from: the primary listen address or one of listen.addresses. Empty means the primary one. The trunk's address family follows it.",
		Example: `"203.0.113.10"`,
	},
	"trunks[].media_address": {
		Help:    "The media address (one of rtpengine.media_addresses, same family as local_address) this trunk's media goes through. Empty means the media address of the link the local address is on. A trunk has exactly one media address, never a list: pick the one of the network this trunk's peer is on. Needs a relay on this host when there are several media addresses.",
		Example: `"203.0.113.10"`,
	},
	"trunks[].tls_context": {
		Help:    "The TLS context that verifies this trunk's certificate and supplies the client certificate the SBC presents to it. Required for a tls trunk, and its ca_file must belong to this peer alone.",
		Example: `"carrier-a-tls"`,
	},
	"trunks[].tls_server_name": {
		Help:    "The server name sent to the trunk (SNI) and checked against its certificate. Empty means the host. Needed on a TLS trunk with alternates, and when the host is an IP address and the certificate names a host.",
		Example: `"sbc.carrier-a.example.net"`,
	},
	"trunks[].media_security": {
		Help:    "What the SBC offers this trunk for media. Empty leaves the caller's offer as it is; off is plain RTP (an SRTP offer is decrypted); optional offers SRTP with SDES keys; required is SRTP (a plain offer is encrypted). SDES puts keys in the SDP, so optional and required work on a tls trunk only.",
		Example: `"off"`,
		Choices: []string{"off", "optional", "required"},
	},
	"trunks[].record": {
		Help:    "When on, every call this trunk takes is recorded at the recording servers (the siprec section) from the moment it is answered. Needs the siprec section.",
		Example: `true`,
	},
	"trunks[].allowed_codecs": {
		Help:    "The audio codecs calls on this trunk may use, by their SDP names. The media relay removes every other audio codec in both directions; a call left with none is refused with 488. Video, text, telephone-event and comfort noise are not touched. Empty means no limit.",
		Example: `["PCMU", "PCMA"]`,
		Choices: AudioCodecs,
		Multi:   true,
	},
	"trunks[].sources": {
		Help:    "Addresses the trunk sends from when they differ from its host (a carrier that answers from several addresses, or a host name trunk). Up to 8 IP addresses; the SBC trusts the trunk only from these. A host name trunk without them is pinned to the first reply, which is weaker.",
		Example: `["198.51.100.21", "198.51.100.22"]`,
	},
	"trunks[].alternates": {
		Help:    "Backup addresses of the same trunk, tried in the order written when the primary is down (it misses 2 OPTIONS probes sent every 5 seconds) or answers a call with 408, 503 or nothing. Up to 7. Only for a UDP or TCP trunk whose host is an IP address, or a TLS trunk with tls_server_name.",
		Example: `[{"host": "198.51.100.30", "port": 5060}]`,
	},
	"trunks[].alternates[].host": {
		Help:    "The backup address, an IP address of the same family as the trunk's local address (not loopback, not the SBC itself).",
		Example: `"198.51.100.30"`,
	},
	"trunks[].alternates[].port": {
		Help:    "The backup address's SIP port, 1 to 65535.",
		Example: `5060`,
	},
	"trunks[].alternates[].weight": {
		Help:    "This address's share when the trunk's distribution is weighted, 1 to 100 (empty means 1). Allowed only with distribution weighted.",
		Example: `10`,
	},
	"trunks[].distribution": {
		Help:    "How calls are spread over the trunk's addresses: failover (the default, the first address that is up), round_robin (each in turn), weighted (in proportion to the weights) or random. In every mode an address that answers 408 or 503, or not at all, hands the call to another. Only for a trunk with alternates.",
		Example: `"failover"`,
		Choices: []string{"failover", "round_robin", "weighted", "random"},
	},
	"trunks[].weight": {
		Help:    "The share of the trunk's own address when distribution is weighted, 1 to 100 (empty means 1). Not allowed with any other distribution.",
		Example: `10`,
	},
	"trunks[].max_calls": {
		Help:    "The most calls the SBC holds to this trunk at once. 0 means no cap. A call over the cap is refused with 503 before anything is sent to the trunk. This is separate from the flood limits, which count requests a second. A call to an emergency number (911 or one of emergency.numbers) from a trusted source is never refused by it: where the call has another trunk to go to it goes there, and on the last it exceeds the cap.",
		Example: `200`,
	},
	"trunks[].max_replay_body": {
		Help:    "The largest answer body (SDP, in bytes) accepted from this trunk, 8192 to 32000. 0 means the default of 32000, which is also the largest the SBC accepts. A lower value saves shared memory; a larger answer is refused and counted.",
		Example: `16000`,
	},
	"trunks[].emergency_reserved": {
		Help:    "How many of max_calls only emergency calls may use: regular calls are refused once max_calls minus this many are in use. Needs max_calls and the emergency class; may not exceed max_calls.",
		Example: `20`,
	},
	"proxy_sets": {
		Help:    "Named lists of trusted addresses. A trunk that names a set (trunks[].proxy_sets) takes SIP from its elements as from its own addresses: calls, in-dialog requests and replies. A set only adds trust: an element never takes away what the trunk's host, alternates or sources already trust. Calls are sent to elements only for a trunk with send_to_proxy_sets. A change holds for the calls that are up too: taking an element out refuses that party's later requests (on a trunk with send_to_proxy_sets the address that answered a call stays accepted for it).",
		Example: `[{"name": "carrier-a-nodes", "elements": [{"address": "203.0.113.16/28"}, {"address": "sip.carrier.example", "ports": ["5060"], "protocols": ["sip-udp"]}]}]`,
	},
	"proxy_sets[].name": {
		Help:    "The set's name, which trunks[].proxy_sets refers to. Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"carrier-a-nodes"`,
	},
	"proxy_sets[].elements": {
		Help:    "The members of the set, 1 to 32. Each is an address with, if wanted, the source ports and protocols it is limited to.",
		Example: `[{"address": "203.0.113.16/28"}]`,
	},
	"proxy_sets[].elements[].address": {
		Help:    "An IP address, a network (CIDR with no host bits set) or a host name. A host name is looked up by the SBC's resolver, never while a call waits, and its last known addresses stay trusted for up to 24 hours when no name server answers.",
		Example: `"203.0.113.16/28"`,
	},
	"proxy_sets[].elements[].ports": {
		Help:    "The source ports the element sends from, as ports or ranges (5060 or 16384-32767), up to 8. Left out: any. They limit SIP over UDP only: the source port of a TCP or TLS connection is never checked, and the media ports are not limited by source port.",
		Example: `["5060"]`,
	},
	"proxy_sets[].elements[].protocols": {
		Help:    "What the element may send: sip-udp, sip-tcp, sip-tls, rtp (RTP and RTCP), t38, msrp. Left out: all of them. rtp and t38 let the address in at the media ports of a trunk that says where its audio comes from; msrp lets an element that is one address connect to the MSRP relay.",
		Example: `["sip-udp", "sip-tls"]`,
		Choices: []string{"sip-udp", "sip-tcp", "sip-tls", "rtp", "t38", "msrp"},
		Multi:   true,
	},
	"trunks[].proxy_sets": {
		Help:    "The names of the proxy sets whose elements are trusted for this trunk, beside its host, alternates and sources. Up to 8.",
		Example: `["carrier-a-nodes"]`,
	},
	"trunks[].send_to_proxy_sets": {
		Help:    "When on, calls to this trunk are sent to elements of its proxy sets too. They are listed after its host and alternates, probed, and failed over in the same way; with distribution round_robin or random ordinary calls are shared out over all of them. On a UDP or TCP trunk with no alternates an emergency call tries the host first, and an ordinary call tries a host that answers no OPTIONS last. An element takes calls only when it is one IP address or host name with exactly one port and only one SIP protocol, the trunk's transport. Needs an IP address as the trunk's host, tls_server_name on a TLS trunk, and no weighted distribution; at most 7 elements and alternates together. See docs/CONFIG.md.",
		Example: `true`,
	},
	"trunks[].preemption": {
		Help:    "No longer has any effect (no call is ever ended for another); the key is still read, so that an older configuration loads. An emergency call with a strong marker to an emergency destination, or to an emergency number from a trusted source, that finds the trunk at max_calls is let in above the limit, and the alarm calls.emergency.overlimit says so.",
		Example: `true`,
	},
	"trunks[].max_cps": {
		Help:    "The most new calls a second to this trunk (a token bucket refilled this many a second). 0 means no limit, maximum 10000. A call over the limit is refused with 503; emergency calls, and calls to an emergency number from a trusted source, are never refused by it.",
		Example: `50`,
	},
	"trunks[].cps_burst": {
		Help:    "How many calls may arrive at once after a quiet time (the size of the bucket). 0 means the same as max_cps. May not be below max_cps, and needs it.",
		Example: `100`,
	},
	"trunks[].media_source": {
		Help:    "From where the relay takes this trunk's audio. any (the default) works with every peer. Anyone who can reach the media ports can speak into a call, and can take over the audio of a party that is silent (for more than 3 s: the party hears nothing until the next re-INVITE). Write media_networks to prevent this. signalled: only the address and port in its SDP; silent both ways behind NAT. learned: only the first address, until the next re-INVITE; silent both ways when it changes or a stranger sends first, and every re-INVITE opens that chance again. follow: only for a peer behind NAT that changes its address without a re-INVITE; a stranger who sends takes the audio. See docs/NETWORK.md.",
		Example: `"any"`,
		Choices: []string{"any", "learned", "signalled", "follow"},
	},
	"trunks[].media_networks": {
		Help:    "The one setting that stops every way a stranger outside these networks has to the audio; a network missing from the list costs that audio. List every address and network (CIDR) this trunk's audio comes from: ask the carrier for its media nodes, which often differ from its SIP addresses. The firewall opens the media ports to these networks alone once every trunk on the same media address has a list, and the callers that are no trunk too (security.media_networks); until then nothing is limited and a note says for whom. Up to 64. Elements of its proxy sets that carry rtp or t38 are let in too. A commit needs this or media_from_sip_addresses.",
		Example: `["203.0.113.0/26"]`,
	},
	"trunks[].media_from_sip_addresses": {
		Help:    "Says that this trunk's audio comes from its SIP addresses: host, alternates, sources and proxy sets. Those are then let in at the media ports, host names looked up. A commit needs this or media_networks for every trunk. Where the carrier sends audio from other addresses than its SIP, list them in media_networks: an address that is missing is a call with no audio, an emergency call too.",
		Example: `true`,
	},
	"trunks[].redirects": {
		Help:    "What the SBC does with a 3xx answer from this trunk: block (the default) refuses it, so the caller gets 502 and never sees a Contact the trunk chose; pass relays it as it is. pass cannot be used with topology_hiding.",
		Example: `"block"`,
		Choices: []string{"block", "pass"},
	},
	"trunks[].refer": {
		Help:    "What the SBC does with a REFER (call transfer) this trunk sends inside a call: refuse (the default) answers 405; pass forwards it, and its progress, to the other side, with Refer-To rewritten to the SBC (refer_to says otherwise) so that the transfer call is a new call under the routing and permission rules. The transfer call runs under the permissions of the side that receives the REFER, not of this trunk: pass lets this trunk choose numbers that the other side will then dial. Emergency calls and emergency targets are transferred only for a trunk marked psap.",
		Example: `"refuse"`,
		Choices: []string{"refuse", "pass"},
	},
	"trunks[].refer_to": {
		Help:    "Where Refer-To points in a passed REFER from this trunk. sbc: at the SBC, so the transfer call comes back and follows its rules. peer: at the side that receives the REFER, with the target as sent (a 911 transfer code is looked up by the ESInet), so the SBC never sees the transfer call and none of its routing or limits apply. Left out: sbc, except that a psap trunk's transfer of an emergency call goes to the peer.",
		Example: `"peer"`,
		Choices: []string{"sbc", "peer"},
	},
	"trunks[].transfer_codes": {
		Help:    "Transfer targets of a psap trunk that count as emergency destinations when the transfer call comes back through the SBC (refer_to sbc). Digits, *, # and +; X is any digit; a trailing . is one or more digits. A county FIPS code (five digits: state or territory, then county) needs no entry; list other forms here, such as prefixes and star codes.",
		Example: `["*9XXXXX"]`,
	},
	"trunks[].psap": {
		Help:    "Marks this trunk as a 911 center (PSAP). On an emergency call that this trunk answered, its REFER is passed on (with attended transfer and location headers), and the transfer call is spared the rate limits and may use the emergency reserve. It goes over a license or trunk limit only when it dials an emergency number, or when the transfer asked for on an emergency call named a county FIPS code or one of transfer_codes. The transfer call otherwise runs under the receiving side's permissions. Needs refer pass.",
		Example: `true`,
	},
	"trunks[].lost_uris": {
		Help:    "The service URIs (sip: or sips:) a LoST answer may name this trunk by. Up to 16; no two trunks share one. Needs the lost section.",
		Example: `["sip:psap1@198.51.100.20"]`,
	},
	"trunks[].msrp": {
		Help:    "When on, MSRP text sessions (text-to-911, RCS) may go to this trunk through the relay. Needs the msrp section, and the trunk needs 1 to 16 addresses (an IP host or sources).",
		Example: `true`,
	},
	"trunks[].msrp_tls_context": {
		Help:    "Makes this trunk's MSRP sessions secure (MSRPS): the name of the context whose ca_file vouches for the trunk's own certificate. A trunk with it takes secure sessions only, one without takes plain sessions only. Each trunk needs a context of its own.",
		Example: `"carrier-a-msrp"`,
	},
	"trunks[].emergency_request_uri": {
		Help:    "What a call routed by LoST carries to this trunk: keep (the default) leaves the service URN and adds a Route to the trunk; rewrite sends sip:911@trunk.",
		Example: `"keep"`,
		Choices: []string{"keep", "rewrite"},
	},
	"trunks[].emergency_by_rules": {
		Help:    "When on, a call that comes in from this trunk and asks for a number of emergency.numbers follows the routing rules and routes, as if there were no location lookup (LoST). For a trunk whose emergency calls are to be sent out, such as the call handling system when a call taker dials 911: write a routing rule for the number with this trunk under from_trunks. Such a call is not routed by its location, and the network it is sent to may send it back. A call for a service URN (urn:service:sos) has no number and is still routed by location. Off by default. Needs the lost section, and the trunk needs addresses (an IP host or sources) that no other trunk sends from.",
		Example: `true`,
	},
	"routes": {
		Help:    "The simple number routing table: calls whose number starts with a prefix go to a trunk, and the longest matching prefix wins. Up to 7000. Routing rules, when present, are read first. A call to an emergency number (911 or one of emergency.numbers) from a trusted source is always routed: the trunk a route names for it is tried first, then every other trunk, the one the call came from last. Write a route for 911 so that the choice is yours; the configuration warns when there is none.",
		Example: `[{"name": "local-911", "prefix": "911", "trunk": "carrier-a"}]`,
	},
	"routes[].name": {
		Help:    "The route's name, for reference. Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"local-911"`,
	},
	"routes[].prefix": {
		Help:    "The leading digits of the number asked for (1 to 32 digits, no '+'). Must be unique across routes.",
		Example: `"911"`,
	},
	"routes[].trunk": {
		Help:    "The name of the trunk a call with this prefix is sent to.",
		Example: `"carrier-a"`,
	},
	"timers": {
		Help:    "The call-handling time limits. Any value left at 0 or out uses its default.",
		Example: `{"ring_seconds": 300, "max_call_seconds": 43200, "no_progress_seconds": 0, "shutdown_wait_seconds": 900}`,
	},
	"timers.ring_seconds": {
		Help:    "How long a call may ring or queue before the SBC gives up on it, 30 to 3600 seconds. 0 means the default of 300. An unanswered 911 call is not given up on: it rings until a side ends it. A PSAP may legitimately queue a call far longer than an enterprise.",
		Example: `300`,
	},
	"timers.max_call_seconds": {
		Help:    "The age at which an answered call is reported as long (alarm calls.long), 3600 to 172800 seconds. 0 means the default of 43200 (12 hours). Nothing happens to the call: it ends with a BYE from a side of it, or when a person ends it.",
		Example: `43200`,
	},
	"timers.no_progress_seconds": {
		Help:    "How long a destination may answer with nothing but 100 Trying before the SBC moves the call to the next destination (an alternate, a LoST default trunk, the next name of a routing rule). 0 means no limit but the ring time; otherwise 2 to 20 and under ring_seconds. A destination that has sent 180 or 183 keeps the call.",
		Example: `0`,
	},
	"timers.shutdown_wait_seconds": {
		Help:    "How long a shutdown or reboot that somebody asked for waits at most for the calls that are up (0 means 900, that is 15 minutes; otherwise 60 to 3600). A node of a pair waits until its standby has the media of every call and then hands them over; an SBC on its own refuses new calls, 911 included, with 503 and waits for the calls to end. Calls still up at the limit end with the host. restart anyway and poweroff anyway in the console do not wait.",
		Example: `900`,
	},
	"security": {
		Help:    "Who may send the SBC calls, and the flood limits that protect it. The defaults are safe: only trunk addresses may send initial INVITEs.",
		Example: `{"allowed_sources": ["192.0.2.0/24"], "limits": {"unknown_invite_per_sec": 5, "trusted_invite_per_sec": 50}}`,
	},
	"security.allowed_sources": {
		Help:    "Who may send initial INVITEs besides the trunks: the PSAPs, gateways and phones that call this SBC, as an IP address, a CIDR (0.0.0.0/0 and ::/0 mean anyone) or a host name. Up to 64. With no trunk and no entry here every initial INVITE is refused with 403, and a refused INVITE counts against its source's flood limit.",
		Example: `["192.0.2.0/24", "pbx.example.net"]`,
	},
	"security.limits": {
		Help:    "The flood limits and capacity settings. A value left at 0 uses its default.",
		Example: `{"unknown_invite_per_sec": 5, "trusted_invite_per_sec": 50, "global_invite_per_sec": 200, "ban_seconds": 60, "tcp_per_source": 64, "shared_memory_mb": 256}`,
	},
	"security.limits.unknown_invite_per_sec": {
		Help:    "How many initial requests a second a source that is neither a trunk nor allowed may send before it is banned (silently dropped) for ban_seconds. 1 to 1000; 0 means the default of 5.",
		Example: `5`,
	},
	"security.limits.trusted_invite_per_sec": {
		Help:    "How many initial INVITEs a second one trusted source may send before the excess is answered 503 with Retry-After. A trusted source is never banned. 1 to 10000; 0 means 50. Not below unknown_invite_per_sec.",
		Example: `50`,
	},
	"security.limits.global_invite_per_sec": {
		Help:    "The cap on initial INVITEs a second from all sources together; the excess gets 503. 1 to 100000; 0 means 200. Not below trusted_invite_per_sec. Emergency calls are exempt.",
		Example: `200`,
	},
	"security.limits.ban_seconds": {
		Help:    "How long an unknown source that exceeded its limit is ignored, 10 to 600 seconds. 0 means the default of 60.",
		Example: `60`,
	},
	"security.limits.tcp_per_source": {
		Help:    "The most TCP connections from one address, 4 to 4096. It applies to every address, trunks included. 0 means the default of 64.",
		Example: `64`,
	},
	"security.limits.shared_memory_mb": {
		Help:    "The shared memory of the signalling service in megabytes (call slots, transactions, dialogs, counters), 64 to 8192. 0 means the default of 256.",
		Example: `256`,
	},
	"security.media_source": {
		Help:    "What media_source of a trunk is, for calls that come in from a source that is no trunk (allowed_sources, classification rules). any (the default) works with every caller, also behind NAT. Anyone who can reach the media ports can speak into a call, and can take over the audio of a party that is silent. Write security.media_networks to prevent this. signalled, learned and follow as for a trunk: follow is only for callers behind NAT whose address changes without a re-INVITE, and signalled silences every caller behind NAT, on an emergency call too. Every trunk with a host name must list its sources for a choice other than any, so that its calls are not taken for those of another caller.",
		Example: `"any"`,
		Choices: []string{"any", "learned", "signalled", "follow"},
	},
	"security.media_networks": {
		Help:    "The one setting that stops every way a stranger outside these networks has to the audio; a network missing from the list costs that audio. List every address and network (CIDR) the audio of callers that are no trunk comes from. The firewall limits the media ports once every trunk on the same media address has media_networks too. Up to 64.",
		Example: `["192.0.2.0/24"]`,
	},
	"security.media_from_sip_addresses": {
		Help:    "As media_from_sip_addresses of a trunk, for the callers that are no trunk: their audio comes from allowed_sources and the sources of the allow rules. A commit needs this or security.media_networks when such callers may call. Not with an allow rule that has no sources, and no commit while a source is every address (0.0.0.0/0).",
		Example: `false`,
	},
	"security.limits.max_refers_per_call": {
		Help:    "How many transfer requests (REFER) of one call are passed on, on trunks with refer pass; the next is refused with 403 and the call goes on. 1 to 100; 0 means the default of 10.",
		Example: `10`,
	},
	"security.allow_clear_srtp_keys": {
		Help:    "When on, SDES keys may cross a signalling that is not encrypted. Off by default: an SDP with a key line from a caller on UDP or TCP is refused. For a lab or load test only; the keys can be read on the wire.",
		Example: `false`,
	},
	"classification": {
		Help:    "Explicit rules that admit or refuse a source before the trunks and security.allowed_sources are read. Read top down; the first rule whose conditions all hold decides. A rule matches what the connection proves (address, transport, listener, client certificate), never what the message claims. Up to 64.",
		Example: `[{"name": "block-scanner", "action": "reject", "sources": ["198.51.100.99"]}]`,
	},
	"classification[].name": {
		Help:    "The rule's name, which routing and number rules can refer to (from_rules). Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"block-scanner"`,
	},
	"classification[].action": {
		Help:    "What happens to a request that meets every condition: allow admits it, reject refuses it.",
		Example: `"reject"`,
		Choices: []string{"allow", "reject"},
	},
	"classification[].sources": {
		Help:    "IP addresses or CIDRs the rule applies to (up to 16, of a family the SBC listens on, host bits clear). A rule needs sources or tls_peer_name.",
		Example: `["198.51.100.99"]`,
	},
	"classification[].transport": {
		Help:    "Limits the rule to requests that arrive over udp, tcp or tls. Empty means any. The SBC must have a listener for it.",
		Example: `"udp"`,
		Choices: []string{"udp", "tcp", "tls"},
	},
	"classification[].local_address": {
		Help:    "Limits the rule to requests that arrive on this listen address. Empty means any.",
		Example: `"203.0.113.10"`,
	},
	"classification[].tls_peer_name": {
		Help:    "Limits the rule to TLS connections whose verified client certificate names this DNS name or IP address. The listener's TLS context must verify client certificates (verify_client optional or required).",
		Example: `"gateway1.example.net"`,
	},
	"routing": {
		Help:    "Ordered rules that choose the trunk (or trunks) for a call before the simple routes table is read. The first rule that takes the call decides; a rule may list several destinations to move on to when one cannot take the call. A rule cannot make a call to an emergency number from a trusted source fail by leaving it out or limiting it to some trunks: such a call that no rule takes goes to every trunk, to the one it came from last, and one a rule takes moves on, after the rule's destinations, to the other trunks. A call marked as an emergency that asks for an ordinary number goes by the routes first and by these rules when no route fits.",
		Example: `[{"name": "emergency-out", "prefix": "911", "to": ["carrier-a", "carrier-b"]}]`,
	},
	"routing[].name": {
		Help:    "The rule's name. Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"emergency-out"`,
	},
	"routing[].from_trunks": {
		Help:    "Limits the rule to calls from these trunks (up to 32). With neither from_trunks nor from_rules the rule takes a call from anywhere. A call to an emergency number from another source still gets through (to every trunk).",
		Example: `["carrier-a"]`,
	},
	"routing[].from_rules": {
		Help:    "Limits the rule to calls admitted by these classification rules (up to 32).",
		Example: `["psap-gateways"]`,
	},
	"routing[].prefix": {
		Help:    "The leading digits of the number asked for (one '+' before it is not counted). Empty takes any number. Not together with pattern.",
		Example: `"911"`,
	},
	"routing[].pattern": {
		Help:    "Matches the whole number instead of a prefix: digits, x for any digit, [...] sets, and a * at the end. Not together with prefix.",
		Example: `"1[2-9]xxxxxxxxx"`,
	},
	"routing[].to": {
		Help:    "The trunk the call goes to, then in order the ones it moves on to when that one cannot take it. 1 to 4 trunks. The trunks must allow the same codecs, media security, media address and address family so the call can move between them.",
		Example: `["carrier-a", "carrier-b"]`,
	},
	"routing[].failover_on": {
		Help:    "The reply codes (400 to 599, but not 401, 407, 486 or 487) that move the call on to the next destination. Empty means 408 and 503. Needs several destinations and does not apply to a parallel rule.",
		Example: `[408, 503]`,
	},
	"routing[].mode": {
		Help:    "serial (the default) tries the destinations one after the other; parallel rings them all at once and the first to answer takes the call. A parallel rule needs 2 to 4 destinations and never takes an emergency number; for a call marked as an emergency its destinations are tried one after the other.",
		Example: `"serial"`,
		Choices: []string{"serial", "parallel"},
	},
	"routing[].record": {
		Help:    "When on, the calls this rule routes are recorded at the recording servers (the siprec section) from the moment they are answered. Needs the siprec section.",
		Example: `true`,
	},
	"number_rules": {
		Help:    "Rules that edit the number asked for. Inbound rules run before routing reads the number; outbound rules run just before the call is sent to the trunk. Within a stage the first rule whose pattern takes the number is the only one applied. A call to an emergency number is never edited, and one that is only marked as an emergency is edited as a last try, when nothing takes its number as dialled. Up to 128.",
		Example: `[{"name": "strip-ten-digit", "stage": "inbound", "pattern": "1xxxxxxxxxx", "remove_left": 1}]`,
	},
	"number_rules[].name": {
		Help:    "The rule's name. Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"strip-ten-digit"`,
	},
	"number_rules[].stage": {
		Help:    "inbound runs before routing reads the number (may be limited with from_trunks and from_rules); outbound runs when the destination trunk is known, just before the call is sent (may be limited with to_trunks).",
		Example: `"inbound"`,
		Choices: []string{"inbound", "outbound"},
	},
	"number_rules[].from_trunks": {
		Help:    "Limits an inbound rule to calls from these trunks (up to 32). Not allowed on an outbound rule.",
		Example: `["carrier-a"]`,
	},
	"number_rules[].from_rules": {
		Help:    "Limits an inbound rule to calls admitted by these classification rules (up to 32). Not allowed on an outbound rule.",
		Example: `["psap-gateways"]`,
	},
	"number_rules[].to_trunks": {
		Help:    "Limits an outbound rule to calls sent to these trunks (up to 32). Empty takes every trunk. Not allowed on an inbound rule.",
		Example: `["carrier-b"]`,
	},
	"number_rules[].pattern": {
		Help:    "What the whole number must match: digits, x for any digit, [...] sets, a * at the end; * alone takes any number. A rule written for an emergency number, or that could turn a number into one, is refused.",
		Example: `"1xxxxxxxxxx"`,
	},
	"number_rules[].remove_left": {
		Help:    "How many digits to remove from the left of a matching number, before anything is added. At least one digit must stay.",
		Example: `1`,
	},
	"number_rules[].remove_right": {
		Help:    "How many digits to remove from the right of a matching number. At least one digit must stay.",
		Example: `0`,
	},
	"number_rules[].add_prefix": {
		Help:    "Digits to put in front of the number after removal.",
		Example: `"011"`,
	},
	"number_rules[].add_suffix": {
		Help:    "Digits to put behind the number after removal.",
		Example: `"0"`,
	},
	"tls_contexts": {
		Help:    "Named sets of certificate files and TLS policy. The SIP TLS listener, TLS trunks, SIPREC, LoST, capture and the other TLS clients refer to one by name. Files live directly in /etc/osbc/tls; the private key is only ever a path. Up to 16.",
		Example: `[{"name": "sip-tls", "certificate_file": "/etc/osbc/tls/sbc.pem", "private_key_file": "/etc/osbc/tls/sbc.key", "ca_file": "/etc/osbc/tls/ca.pem"}]`,
	},
	"tls_contexts[].name": {
		Help:    "The context's name, used by the other sections. Lower case letter first, then lower case letters, digits, '_' or '-', at most 32 characters. Must be unique.",
		Example: `"sip-tls"`,
	},
	"tls_contexts[].certificate_file": {
		Help:    "The certificate (PEM, leaf first then the chain) the SBC presents, a file directly in /etc/osbc/tls ending .pem or .crt. Goes with private_key_file; a context with neither can only verify peers.",
		Example: `"/etc/osbc/tls/sbc.pem"`,
	},
	"tls_contexts[].private_key_file": {
		Help:    "The private key for certificate_file, a file directly in /etc/osbc/tls ending .key. It is a path only: never key material, and a different file from the certificate.",
		Example: `"/etc/osbc/tls/sbc.key"`,
	},
	"tls_contexts[].ca_file": {
		Help:    "The PEM bundle of the certificate authorities that sign the certificates of the peers (a trunk's server, or the clients of the listener). A TLS trunk's context needs one; there is no fallback to the system bundle. Keep it to that one peer's authority, and do not share it between trunks.",
		Example: `"/etc/osbc/tls/carrier-a-ca.pem"`,
	},
	"tls_contexts[].min_version": {
		Help:    "The oldest TLS version offered: 1.2 (the default) or 1.3. Older versions are never offered.",
		Example: `"1.2"`,
		Choices: []string{"1.2", "1.3"},
	},
	"tls_contexts[].verify_client": {
		Help:    "The listener's client-certificate policy: off (the default), optional (not required, but if presented it must verify) or required (mutual TLS). Needs ca_file and is meaningful only for the listener's context.",
		Example: `"off"`,
		Choices: []string{"off", "optional", "required"},
	},
	"tls_contexts[].crl_urls": {
		Help:    "The http or https addresses the SBC fetches the certificate revocation lists of ca_file's authorities from (up to 16, every authority needs one; no credentials, query or fragment). Only these are fetched. Refreshed every 6 hours; with no good list the context is not checked and a major alarm says so.",
		Example: `["http://crl.example.net/ca.crl"]`,
	},
	"tls_contexts[].ocsp_url": {
		Help:    "The OCSP responder (http or https) asked whether the peer certificates in ocsp_cert_files are revoked. Only this address is used. Goes with ocsp_cert_files, needs ca_file, and applies to TLS trunks only. An answer is asked for every 6 hours; a revoked certificate is refused.",
		Example: `"http://ocsp.example.net"`,
	},
	"tls_contexts[].ocsp_cert_files": {
		Help:    "The peers' certificates (PEM, issued by an authority of ca_file; a .pem or .crt file directly in /etc/osbc/tls, up to 16) that the SBC checks by OCSP. A certificate not listed is not checked.",
		Example: `["/etc/osbc/tls/carrier-a-peer.pem"]`,
	},
	"interfaces": {
		Help:    "The host's network links and the role of each (management, service or ha). Without this section the addresses in listen and rtpengine are used as given; with it, every service address must be on a link allowed to carry it, so signalling and media cannot end up on the management network by a typing mistake. Up to 16.",
		Example: `[{"name": "eth0", "kind": "ethernet", "role": "service", "addresses": ["203.0.113.10/24"], "gateway": "203.0.113.1", "default_route": true}]`,
	},
	"interfaces[].name": {
		Help:    "For an ethernet link, pick one of the NICs this host has (the name identifies the NIC; no hardware address is needed). Otherwise the device name in the kernel, at most 15 characters (lower case letter first, then letters, digits, '_', '.' or '-'). An ethernet link is named as the system names it; a VLAN or bond is created with this name.",
		Example: `"eth0"`,
	},
	"interfaces[].kind": {
		Help:    "ethernet (a NIC), vlan (a tagged VLAN on a link) or bond (several NICs together).",
		Example: `"ethernet"`,
		Choices: []string{"ethernet", "vlan", "bond"},
	},
	"interfaces[].mac": {
		Help:    "Pins an ethernet link to the NIC with this hardware address (lower case, colon separated) so it stays the same link if the kernel names the NICs in another order. Ethernet only.",
		Example: `"02:00:00:00:00:01"`,
	},
	"interfaces[].parent": {
		Help:    "The link this VLAN runs on: pick an ethernet link or a bond of this configuration. Only a VLAN has a parent (a tagged copy of its link); this page shows the field only for a VLAN.",
		Example: `"eth0"`,
	},
	"interfaces[].vlan_id": {
		Help:    "For a vlan: its tag, 1 to 4094.",
		Example: `100`,
	},
	"interfaces[].members": {
		Help:    "For a bond: the ethernet links it joins. Each must be an ethernet link of this list, listed once; the members carry no role or address.",
		Example: `["eth1", "eth2"]`,
	},
	"interfaces[].bond_mode": {
		Help:    "For a bond: active-backup (the default; one link carries, the other waits) or 802.3ad (LACP, needs switch support).",
		Example: `"active-backup"`,
		Choices: []string{"active-backup", "802.3ad"},
	},
	"interfaces[].role": {
		Help:    "What the link is for: management (the API and SSH), service (signalling and media) or ha (the heartbeat and replication link of a pair). Empty only for a link that merely carries others (a bond member or a VLAN parent). A link with an address needs a role.",
		Example: `"service"`,
		Choices: []string{"management", "service", "ha"},
	},
	"interfaces[].carries": {
		Help:    "What a service link may carry: signaling, media, or both (the default). Only for a service link.",
		Example: `["signaling", "media"]`,
		Choices: []string{"signaling", "media"},
		Multi:   true,
	},
	"interfaces[].addresses": {
		Help:    "The link's addresses with their prefix length, such as 203.0.113.10/24. Up to 8; a link with a role needs at least one.",
		Example: `["203.0.113.10/24"]`,
	},
	"interfaces[].gateway": {
		Help:    "The IPv4 next hop of the link's networks. It makes a route for the link's own traffic; it is the host's default route only when default_route is set. The HA link has none.",
		Example: `"203.0.113.1"`,
	},
	"interfaces[].gateway6": {
		Help:    "The IPv6 next hop of the link's networks (a link-local address is allowed). Same meaning as gateway for IPv6.",
		Example: `"2001:db8::1"`,
	},
	"interfaces[].default_route": {
		Help:    "Makes this link's gateway the host's default route. At most one link may do so for each address family.",
		Example: `true`,
	},
	"interfaces[].mtu": {
		Help:    "The link's MTU, 576 to 9216. Empty keeps the kernel's. A VLAN's MTU may not exceed its parent's, and a bond's members take the bond's.",
		Example: `1500`,
	},
	"interfaces[].allowed_sources": {
		Help:    "For the management link only: who may reach the management API and SSH through it, as addresses or CIDRs (unicast, no wider than /8 IPv4 or /32 IPv6). At least one: a management link nobody may reach is refused. The firewall lets nothing else in on that link.",
		Example: `["192.0.2.0/24"]`,
	},
	"interfaces[].https_port": {
		Help:    "For the management link only: the port of the management API. Empty means 8443.",
		Example: `8443`,
	},
	"interfaces[].ssh_port": {
		Help:    "For the management link only: the SSH port. Empty means 22.",
		Example: `22`,
	},
	"emergency": {
		Help:    "The emergency class (911/112 style calls), a paid feature that needs the nena entitlement in the licence (without it the SBC refuses a configuration that has this section). Its presence switches it on. An initial INVITE from an eligible address that carries an emergency marker (a urn:service:sos URI, a Resource-Priority of esnet or emergency, Priority: emergency, or one of the numbers) is recognised as an emergency call. It is exempt from the per-source and global INVITE flood limits and the trunk call-rate limit, can use capacity reserved on a trunk, and with a strong marker goes over a full trunk's limit without ending another call, with caps of its own so the exemption cannot be abused.",
		Example: `{"numbers": ["911"], "max_invite_per_sec": 500, "trusted_from": "trunks"}`,
	},
	"emergency.numbers": {
		Help:    "Dialled numbers (Request-URI users, digits only, 1 to 16 digits, up to 16 of them, for example 911 or 112) that count as emergency calls. Matching is exact: 9111 and +911 are not markers. Number rules may not edit them. A trusted source (a trunk's address or an allowed source) may always dial 911 and these numbers: no routing rule, route gap, flood limit or trunk cap refuses the call (licensing is unchanged: the emergency class with its markers and caps of its own still needs the nena entitlement).",
		Example: `["911", "112"]`,
	},
	"emergency.max_invite_per_sec": {
		Help:    "The cap on all emergency INVITEs together, 1 to 10000 a second; 0 means the default of 500. It keeps the exemption from being abused with a stolen trunk address. Above it the INVITE gets 503.",
		Example: `500`,
	},
	"emergency.max_invite_per_source_per_sec": {
		Help:    "The cap on the emergency INVITEs of one source address a second. 0 means half of max_invite_per_sec (at least 1); it may not exceed the overall cap. It stops one source using up the cap of every other trunk.",
		Example: `250`,
	},
	"emergency.trusted_from": {
		Help:    "Whose emergency markers are honoured: trunks (the default) means only the trunks' configured addresses; trunks_and_allowed also honours the allowed IP addresses and CIDRs (a range wider than /24 IPv4 or /48 IPv6 is then refused, because anyone in it would bypass the limits). An address a DNS name resolved to is never eligible.",
		Example: `"trunks"`,
		Choices: []string{"trunks", "trunks_and_allowed"},
	},
	"lost": {
		Help:    "LoST routing of emergency calls by the caller's location (RFC 5222), a paid, licensed feature: its presence switches it on. The SBC asks a LoST server (an ECRF) where the call belongs and sends it to the trunk that has that service URI. Needs the emergency class.",
		Example: `{"servers": ["https://lost.example.net/lost"], "tls_context": "lost-tls", "default_trunk": "carrier-a"}`,
	},
	"lost.servers": {
		Help:    "The LoST servers (ECRFs), asked in the order written, 1 to 4: https addresses, or http ones when insecure_http is on.",
		Example: `["https://lost.example.net/lost"]`,
	},
	"lost.tls_context": {
		Help:    "The TLS context whose ca_file verifies the https servers (and the dereference hosts); its certificate and key, if any, are presented to them. Needed when any server is https.",
		Example: `"lost-tls"`,
	},
	"lost.insecure_http": {
		Help:    "Allows http (unencrypted) LoST servers. The caller's location then travels in the clear. Off by default.",
		Example: `false`,
	},
	"lost.dereference_hosts": {
		Help:    "The location servers, as host:port (up to 8), whose https location URIs (location by reference, RFC 6753) are fetched when a request carries no location by value. None means a location by reference is never fetched. Needs i3_logging, because the fetch is logged.",
		Example: `["location.example.net:443"]`,
	},
	"lost.service": {
		Help:    "The service URN asked for when a call carries none (it was dialled as an emergency number), such as urn:service:sos. Lower case, at most 128 characters.",
		Example: `"urn:service:sos"`,
	},
	"lost.timeout_ms": {
		Help:    "How long one server may take to answer, 100 to 1500 milliseconds. 0 means the default of 800.",
		Example: `800`,
	},
	"lost.default_trunk": {
		Help:    "The trunk that takes every call the LoST answer does not place (and a call that finds all workers busy). Required.",
		Example: `"carrier-a"`,
	},
	"lost.max_cache_seconds": {
		Help:    "The longest an answer is kept, 1 to 86400 seconds. 0 means the default of 3600.",
		Example: `3600`,
	},
	"lost.workers": {
		Help:    "How many processes ask the LoST sidecar, 1 to 64 (0 means 16). That many calls at most wait for an answer at once; a further one goes to the default trunk without a query.",
		Example: `16`,
	},
	"msrp": {
		Help:    "The MSRP relay for text-to-911 and RCS sessions (RFC 4975), a paid feature: its presence switches it on. A trunk takes MSRP sessions when it has msrp set. Needs the emergency class. Every field is optional.",
		Example: `{"port": 2855, "max_sessions": 2048, "content_types": ["text/plain"]}`,
	},
	"msrp.port": {
		Help:    "The port the relay listens on at each service address, 1024 to 65535 and not a SIP port or the kernel's ephemeral range. 0 means the default of 2855.",
		Example: `2855`,
	},
	"msrp.max_sessions": {
		Help:    "How many MSRP sessions may be open at once, 1 to 100000. 0 means the default of 2048.",
		Example: `2048`,
	},
	"msrp.max_message_bytes": {
		Help:    "The most bytes of one message (sent as chunks), up to 67108864. 0 means the default of 65536.",
		Example: `65536`,
	},
	"msrp.content_types": {
		Help:    "The media types that cross, in lower case, without parameters or wildcards (up to 16, 1024 bytes together). Empty means text/plain, application/im-iscomposing+xml and message/imdn+xml. message/cpim is not in the default because its inner headers carry addresses.",
		Example: `["text/plain", "message/imdn+xml"]`,
	},
	"msrp.files": {
		Help:    "Lets files cross (RCS), with media types and a size of their own. Without it only content_types cross.",
		Example: `{"content_types": ["image/jpeg", "image/png"], "max_bytes": 5242880}`,
	},
	"msrp.files.content_types": {
		Help:    "The media types of the files, in lower case, without parameters, and not among the message content_types.",
		Example: `["image/jpeg", "image/png"]`,
	},
	"msrp.files.max_bytes": {
		Help:    "The most bytes of one file, 1 to 67108864. Required.",
		Example: `5242880`,
	},
	"msrp.files.bytes_per_second": {
		Help:    "The pace of the files of one side of a session, 65536 to 1073741824 bytes a second. 0 means 1 MiB a second; not above total_bytes_per_second.",
		Example: `1048576`,
	},
	"msrp.files.total_bytes_per_second": {
		Help:    "The pace of the files of all sessions together, 65536 to 1073741824 bytes a second. 0 means 8 MiB a second.",
		Example: `8388608`,
	},
	"msrp.tls_context": {
		Help:    "Turns MSRPS (TLS on both legs) on: the context whose certificate the relay presents and whose ca_file the callers' certificates must chain to. It must be the relay's own, not one the SIP listener or a trunk uses. Without it the relay carries plain MSRP only.",
		Example: `"msrp-tls"`,
	},
	"msrp.tls_port": {
		Help:    "The port of the secure listener at each service address, 1024 to 65535. 0 means the default of 2856. Needs tls_context.",
		Example: `2856`,
	},
	"siprec": {
		Help:    "Call recording at SIPREC recording servers (RFC 7866), a paid, licensed feature: its presence switches the recording client on. Calls are recorded when a trunk or routing rule has record set, or when an administrator starts a recording through the API; never because a peer asks.",
		Example: `{"servers": ["rec1.example.net:5060"], "mode": "active-standby", "transport": "udp"}`,
	},
	"siprec.servers": {
		Help:    "The recording servers as host:port, 1 to 8, in the order they are tried. The number of servers times timeout_seconds may not exceed 45 seconds.",
		Example: `["rec1.example.net:5060", "rec2.example.net:5060"]`,
	},
	"siprec.mode": {
		Help:    "active-standby (the default) uses the first server that answers; parallel records each call at several servers at once (see parallel).",
		Example: `"active-standby"`,
		Choices: []string{"active-standby", "parallel"},
	},
	"siprec.parallel": {
		Help:    "How many servers record a call at once. Only with mode parallel: 2 up to the number of servers.",
		Example: `2`,
	},
	"siprec.transport": {
		Help:    "udp (the default), tcp or tls. Over tls the servers are verified against the ca_file of tls_context and the certificate (if the context has one) is presented to a server that asks.",
		Example: `"udp"`,
		Choices: []string{"udp", "tcp", "tls"},
	},
	"siprec.tls_context": {
		Help:    "The TLS context of a tls transport; its ca_file verifies the recording servers. Required for tls, not allowed for another transport. Give it a context of its own (without crl_urls, ocsp, min_version or verify_client).",
		Example: `"siprec-tls"`,
	},
	"siprec.timeout_seconds": {
		Help:    "How long to wait for a server's answer, 1 to 30 seconds. 0 means the default of 8.",
		Example: `8`,
	},
	"i3_logging": {
		Help:    "Sends NENA i3 LogEvents about emergency calls to the agency's Logging Services, a paid, licensed feature. Its presence switches it on, but it is not active yet: a configuration that has it is refused when stored or rendered. Needs the emergency class.",
		Example: `{"element_id": "sbc1.example.net", "agency_id": "agency.example", "servers": [{"url": "https://log1.example.net/logevents", "name": "log1"}, {"url": "https://log2.example.net/logevents", "name": "log2"}], "tls_context": "i3-tls", "signing": {"mode": "prefer"}}`,
	},
	"i3_logging.element_id": {
		Help:    "The FQDN of this element (at least two labels, not an address, at most 253 characters). It appears in every event and in the emergency call and incident identifiers it makes.",
		Example: `"sbc1.example.net"`,
	},
	"i3_logging.agency_id": {
		Help:    "Names the agency the events are for: 1 to 64 letters, digits, '.', '-' or '_', starting and ending with a letter or digit.",
		Example: `"agency.example"`,
	},
	"i3_logging.servers": {
		Help:    "The Logging Services, tried in the order written, 1 to 4: https addresses, or http with insecure_http. NENA expects two; one needs single_server_ok.",
		Example: `[{"url": "https://log1.example.net/logevents", "name": "log1"}]`,
	},
	"i3_logging.servers[].url": {
		Help:    "The Logging Service address: https (or http with insecure_http), a host, an optional port and a plain path, at most 512 characters, with no credentials, query or fragment.",
		Example: `"https://log1.example.net/logevents"`,
	},
	"i3_logging.servers[].name": {
		Help:    "What alarms and the status call this server (1 to 64 letters, digits, '.', '-' or '_'). Optional; an unnamed one is server1, server2 and so on by its place. Must be unique.",
		Example: `"log1"`,
	},
	"i3_logging.tls_context": {
		Help:    "The TLS context that verifies the https servers (its ca_file) and presents this element's certificate to them. NENA requires mutual TLS, so it needs a certificate and key as well as a ca_file.",
		Example: `"i3-tls"`,
	},
	"i3_logging.insecure_http": {
		Help:    "Allows http (unencrypted) Logging Services. The events carry call data, which then travels in the clear. Off by default.",
		Example: `false`,
	},
	"i3_logging.single_server_ok": {
		Help:    "Acknowledges that only one Logging Service is configured, where NENA expects two. Without it a single server is refused.",
		Example: `false`,
	},
	"i3_logging.signing": {
		Help:    "How each event is signed (JWS, EdDSA): the mode and the key and certificate files.",
		Example: `{"mode": "prefer", "key": "/etc/osbc/tls/i3-sign.key", "cert": "/etc/osbc/tls/i3-sign.pem"}`,
	},
	"i3_logging.signing.mode": {
		Help:    "prefer (the default) signs when a key is configured; require needs a key and never sends an unsigned event; none does not sign and takes no key or cert.",
		Example: `"prefer"`,
		Choices: []string{"prefer", "require", "none"},
	},
	"i3_logging.signing.key": {
		Help:    "The signing private key, a file directly in /etc/osbc/tls ending .key. A path only. Goes with cert.",
		Example: `"/etc/osbc/tls/i3-sign.key"`,
	},
	"i3_logging.signing.cert": {
		Help:    "The signing certificate, a file directly in /etc/osbc/tls ending .pem or .crt (never .key), a different file from the key. Goes with key.",
		Example: `"/etc/osbc/tls/i3-sign.pem"`,
	},
	"i3_logging.spool_max_mb": {
		Help:    "The most disk the events waiting for a server may take, 64 to 65536 MB. 0 means the default of 2048.",
		Example: `2048`,
	},
	"i3_logging.max_age_hours": {
		Help:    "How long an event waiting for a server is kept, 1 to 720 hours. 0 means the default of 168 (one week).",
		Example: `168`,
	},
	"capture": {
		Help:    "Sends a copy of the SBC's signalling, and the statistics of its media, to monitoring tools (Homer, HEPIC, sngrep, VoIPmonitor, Wireshark). Its presence switches it on; each feed is one destination, up to 4. The real traffic is never changed.",
		Example: `{"feeds": [{"name": "homer", "type": "hep", "address": "homer.example.net:9060", "transport": "tls", "tls_context": "homer-tls", "sip": true}]}`,
	},
	"capture.feeds": {
		Help:    "The destinations of the copy, 1 to 4.",
		Example: `[{"name": "homer", "type": "hep", "address": "homer.example.net:9060", "transport": "tls", "tls_context": "homer-tls", "sip": true}]`,
	},
	"capture.feeds[].name": {
		Help:    "What alarms, metrics and the status call the feed: 1 to 32 lower case letters, digits or '-', starting with a letter. Must be unique.",
		Example: `"homer"`,
	},
	"capture.feeds[].type": {
		Help:    "The kind of feed. Only hep (HEP, the open protocol read by Homer, HEPIC, heplify-server and others) exists so far.",
		Example: `"hep"`,
		Choices: []string{"hep"},
	},
	"capture.feeds[].address": {
		Help:    "The receiver: a host name or address with an optional port (9060 by default); an IPv6 address goes in brackets. A receiver on this host needs allow_local; link-local addresses and cloud metadata services are never accepted.",
		Example: `"homer.example.net:9060"`,
	},
	"capture.feeds[].transport": {
		Help:    "tls (the default, encrypted, verified by tls_context), or tcp or udp, which send the copy in the clear and need insecure_plaintext.",
		Example: `"tls"`,
		Choices: []string{"tls", "tcp", "udp"},
	},
	"capture.feeds[].insecure_plaintext": {
		Help:    "Acknowledges that tcp and udp send the copy in the clear. Required for tcp and udp, refused for tls.",
		Example: `false`,
	},
	"capture.feeds[].tls_context": {
		Help:    "The TLS context whose ca_file verifies the receiver (tls only); its certificate and key, if any, are presented to it. Required for a tls feed.",
		Example: `"homer-tls"`,
	},
	"capture.feeds[].sip": {
		Help:    "Puts the SIP messages in the feed. A feed must carry sip or rtcp.",
		Example: `true`,
	},
	"capture.feeds[].rtcp": {
		Help:    "Puts the RTCP statistics of the media relay in the feed. Only one feed may carry it; it needs an IP address receiver, a relay on this host, udp or tcp, hep_version 3 and no auth_key_file.",
		Example: `false`,
	},
	"capture.feeds[].include_bodies": {
		Help:    "Puts the bodies of the SIP messages (the SDP and the location of an emergency call) in the copy; without it the copy has the headers only. Needs tls, because bodies carry location and media addresses.",
		Example: `false`,
	},
	"capture.feeds[].hep_version": {
		Help:    "The HEP version: 2 (SIP only, over udp or tcp, one receiver) or 3 (the default). 0 means 3.",
		Example: `3`,
	},
	"capture.feeds[].capture_id": {
		Help:    "The agent id the receiver sees in every packet of the feed, 1 to 2147483647 (1 to 65535 for hep_version 2). All feeds that carry sip use the same one.",
		Example: `101`,
	},
	"capture.feeds[].auth_key_file": {
		Help:    "A file holding the receiver's password (HEP's authentication chunk): a .secret file directly in /etc/osbc-capture/; upload it with the button. A path only, never the password. Over tls only, and a feed with one carries no rtcp.",
		Example: `"/etc/osbc-capture/homer.secret"`,
	},
	"capture.feeds[].interface": {
		Help:    "The link (management or service role) whose network reaches the receiver; the firewall lets the copy leave by no other. Required when the configuration has interfaces.",
		Example: `"mgmt0"`,
	},
	"capture.feeds[].max_pps": {
		Help:    "The most SIP messages a second the feed takes; the rest are dropped and counted. 1 to 20000; 0 means the default of 1000.",
		Example: `1000`,
	},
	"capture.feeds[].allow_local": {
		Help:    "Accepts a receiver on this host (a loopback address). A link-local address or a cloud metadata service is never accepted.",
		Example: `false`,
	},
	"topology_hiding": {
		Help:    "Keeps the addresses of the network behind the SBC from the far side of a call: the Via, Record-Route and Contact headers carry the SBC's address, with the real value kept in an encoded parameter only this SBC (and its pair partner) can read. Its presence switches it on. Trunks may not pass redirects on while it is on.",
		Example: `{"mask_address": "203.0.113.10"}`,
	},
	"topology_hiding.mask_address": {
		Help:    "The address the rewritten headers carry: one of the addresses the SBC listens on. Empty means listen.address.",
		Example: `"203.0.113.10"`,
	},
	"ha": {
		Help:    "Makes this node one of an active/standby pair on one site. The peers reach the pair on virtual addresses the active node holds. Needs interfaces, because the heartbeat paths are named by the links they run on. Absent means a single SBC.",
		Example: `{"node_id": 1, "link": {"local": "10.255.0.1", "peer": "10.255.0.2"}, "second": {"local": "192.0.2.11", "peer": "192.0.2.12"}, "vips": ["203.0.113.10/24"], "gateway": "203.0.113.1", "on_fence_failure": "hold"}`,
	},
	"ha.node_id": {
		Help:    "1 or 2. The two nodes have different ids; the lower id wins a tie in the arbiter.",
		Example: `1`,
	},
	"ha.link": {
		Help:    "The dedicated HA link: this node's address on it and the peer's. They must be in the same network.",
		Example: `{"local": "10.255.0.1", "peer": "10.255.0.2"}`,
	},
	"ha.link.local": {
		Help:    "This node's address on the HA link (an address of the ha-role link).",
		Example: `"10.255.0.1"`,
	},
	"ha.link.peer": {
		Help:    "The peer node's address on the HA link: in the same network as the local address, and not the network, broadcast or a router address. After a change of an address of ha.link or ha.second neither node powers the other off or takes over by itself until they have heard each other on the new addresses: make the change on both nodes, one path at a time.",
		Example: `"10.255.0.2"`,
	},
	"ha.second": {
		Help:    "The second heartbeat path, on the management network, so that losing the HA link alone is not taken for the peer being dead.",
		Example: `{"local": "192.0.2.11", "peer": "192.0.2.12"}`,
	},
	"ha.second.local": {
		Help:    "This node's address on the management link.",
		Example: `"192.0.2.11"`,
	},
	"ha.second.peer": {
		Help:    "The peer node's address on the management network, in the same network as the local address. After a change, see ha.link.peer.",
		Example: `"192.0.2.12"`,
	},
	"ha.vips": {
		Help:    "The virtual addresses the active node holds, each with the prefix length of the service link it is on (1 to 8). Peers reach the pair on them; listen and the media addresses are written from them so both nodes have the same configuration.",
		Example: `["203.0.113.10/24"]`,
	},
	"ha.management_vip": {
		Help:    "Optional. One address of the management link's network, with its prefix length, that the active node holds, so that the GUI, the API and SSH always reach the active node on one address whichever node that is (the standby never holds it). Not an address of any link of either node, not the network, broadcast or router address, and not one of the virtual addresses of ha.vips, the peer's addresses, the BMC or the gateway. The management link's allowed_sources apply to it unchanged. The certificate of the API must name this address.",
		Example: `"10.0.0.20/24"`,
	},
	"ha.gateway": {
		Help:    "The address each node probes to know that it reaches the network upstream (the tie-break of the arbiter). An address in a service network that is not one of this node's or a virtual address.",
		Example: `"203.0.113.1"`,
	},
	"ha.fence": {
		Help:    "How a node powers the peer off before it takes over (fencing), so that the two nodes are never active at once. Leave it off (not ticked) and the standby has no way to power the peer off; on_fence_failure then decides what it does when the peer goes silent: hold means it never takes over by itself (it waits and raises an alarm until a person powers the other node off and takes over by hand on this one: Maintenance, Take over by hand, or ha takeover in its console), promote means it takes over anyway, and if only the link between the nodes failed both nodes end up active. Add it last, after the two nodes have been seen to hear each other: before that a node neither uses it nor takes over by itself, because a peer that was never heard may be a healthy one that is still being set up. With a fence, node 2 waits about 45 seconds longer than node 1 after a start in which it does not hear node 1, so that the two do not power each other off. Tick it and pick a method: ipmi for a physical server's BMC, redfish for a server's Redfish API or an emulator in front of a virtual machine, proxmox for a Proxmox VE virtual machine.",
		Example: `{"method": "ipmi", "address": "192.0.2.50", "user": "fence", "credentials_file": "/etc/osbc-ha/fence.cred", "system_guid": "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab"}`,
	},
	"ha.fence.method": {
		Help:    "How the peer is powered off. ipmi: the peer's BMC over IPMI (address, user, credentials_file, system_guid, cipher_suite). redfish: the standard Redfish API of a server's BMC such as iDRAC or iLO, or of a Redfish emulator in front of a virtual machine (address, port, user, credentials_file, system_id, system_uuid, ca_file; the certificate is always verified). proxmox: the Proxmox VE API for a virtual machine (address, port, node, vmid, user, credentials_file, ca_file, system_uuid; the certificate is always verified). The form shows only the fields of the method chosen.",
		Example: `"redfish"`,
		Choices: []string{"ipmi", "redfish", "proxmox"},
	},
	"ha.fence.address": {
		Help:    "The address of the peer's BMC (ipmi), Redfish endpoint (redfish) or Proxmox VE API (proxmox), in the management network, not an address of this node or the peer's own. For redfish and proxmox the endpoint's certificate must name this address.",
		Example: `"192.0.2.50"`,
	},
	"ha.fence.user": {
		Help:    "The user that unlocks the endpoint. ipmi: 1 to 16 letters, digits, dots, dashes or underscores, starting with a letter or digit (the IPMI limit). redfish: the same, up to 64, and @ as well. proxmox: the API token id, user@realm!tokenname.",
		Example: `"fence"`,
	},
	"ha.fence.credentials_file": {
		Help:    "The file with the secret that unlocks the endpoint, directly in /etc/osbc-ha/ (only root reads it, mode 0600); upload it with the button. ipmi and redfish: the BMC password alone on one line with no spaces (up to 20 bytes for ipmi, 127 for redfish). proxmox: the API token secret alone. A path only: the configuration never holds a password.",
		Example: `"/etc/osbc-ha/fence.cred"`,
	},
	"ha.fence.system_guid": {
		Help:    "ipmi only: the identity of the peer's BMC (ipmitool mc guid), lower case. The fence refuses to act on a BMC that reports another, so a typo or reassigned address cannot power off the wrong machine. It must not be this node's own: the node would power itself off (refused at the commit when this node can tell). Not a secret. Read it on the peer itself with 'Read this node's BMC GUID', or from this form with 'Read the GUID from the BMC address' (over the network, with the address, user, cipher suite and the uploaded credential file); a virtual machine whose guest cannot read its own BMC can use the network read, or redfish or proxmox.",
		Example: `"6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab"`,
	},
	"ha.fence.cipher_suite": {
		Help:    "ipmi only: the IPMI cipher suite of the session with the peer's BMC. 17 (the default when left out) is SHA256 and AES; 3 is SHA1 and AES. Use 3 only for a BMC that cannot do 17 (it answers 'invalid authentication algorithm'; many older BMCs and virtual BMCs such as OpenIPMI ipmi_sim): it is weaker. Only 3 and 17 are accepted.",
		Example: `3`,
	},
	"ha.fence.port": {
		Help:    "redfish and proxmox: the HTTPS port of the endpoint (443 for redfish when left out; the Proxmox API listens on 8006). Plain HTTP is never used.",
		Example: `8443`,
	},
	"ha.fence.system_id": {
		Help:    "redfish only: the id of the peer's ComputerSystem, the last part of /redfish/v1/Systems/<id> (for example 1, System.Embedded.1 or the name of a virtual machine in an emulator).",
		Example: `"System.Embedded.1"`,
	},
	"ha.fence.system_uuid": {
		Help:    "redfish and proxmox: the SMBIOS system UUID of the peer, in lower case. For redfish it is the UUID property of the peer's system (/redfish/v1/Systems/<id>); for proxmox the smbios1 uuid of the peer's virtual machine. The UUID of this node itself is refused: the node would power itself off. The fence refuses to power off a machine that reports another UUID, so a typo or a reassigned address cannot power off the wrong machine. Not a secret. Read it on the peer itself with 'Read this node's system UUID' in the form.",
		Example: `"4c4c4544-0042-5710-8052-b4c04f4d3332"`,
	},
	"ha.fence.ca_file": {
		Help:    "redfish and proxmox: a PEM file, directly in /etc/osbc-ha/, with the certificate authority that signed the endpoint's certificate (or the endpoint's own certificate); upload it with the button. Left out, the system's trusted roots are used. The certificate is always verified; there is no way to switch that off.",
		Example: `"/etc/osbc-ha/redfish-ca.pem"`,
	},
	"ha.fence.node": {
		Help:    "proxmox only: the name of the Proxmox node the peer's VM runs on, as the Proxmox web interface lists it (letters, digits and dashes).",
		Example: `"pve1"`,
	},
	"ha.fence.vmid": {
		Help:    "proxmox only: the id of the peer's VM in Proxmox (100 or more). The fence stops this VM only if its SMBIOS UUID is system_uuid, so a wrong or re-used id cannot stop another machine. The API token needs the VM.PowerMgmt and VM.Audit privileges on /vms/<vmid> and nothing else.",
		Example: `101`,
	},
	"ha.on_fence_failure": {
		Help:    "What a standby does when it cannot fence the peer, and what it does when there is no fence at all. hold: it raises an alarm and does not take over while the peer might still be running (safe from two active nodes; with no fence the pair then never fails over by itself: a person powers the other node off and takes over by hand, Maintenance, Take over by hand, or ha takeover in its console). With a fence it tries the fence again about every 30 seconds while the peer stays silent, and takes over once the peer is confirmed off: before you work on the other node, quiesce the standby (once the other node is silent that is refused: use ha leave in the console of the standby instead, and ha join afterwards), or that node may be powered off when it is on and silent. promote: it takes over anyway, also when the fence was tried and the controller says that the other node is still on, with the risk of two nodes active at once. With either value a node waits for a person while the two nodes have never heard each other. There is no default; it is a decision for each site.",
		Example: `"hold"`,
		Choices: []string{"hold", "promote"},
	},
	"ha.heartbeat_ms": {
		Help:    "The interval between heartbeats, 100 to 5000 milliseconds. 0 means the default of 500.",
		Example: `500`,
	},
	"ha.dead_ms": {
		Help:    "How long a peer may be silent on a path before the path is lost, in milliseconds: at least five heartbeats and 100 ms, at most 60000. 0 means six heartbeats. Take four heartbeats and 1000 ms or more: with less than four heartbeats and 800 ms the other node can power this one off when its HA service has only crashed and is on its way back (a warning says so).",
		Example: `3000`,
	},
	"logging": {
		Help:    "How long the host keeps its journal. Absent means the default of 30 days.",
		Example: `{"retention_days": 30}`,
	},
	"snmp": {
		Help:    "Lets a monitoring system read the state of the SBC over SNMPv3: its presence switches the agent on. It is read-only, answers on the management link only, needs authentication and encryption, and has no community strings. The module files (MIBs) for the monitoring system can be downloaded on this page. In a pair, each node answers for itself on its own management address: enter both nodes in the monitoring system. Absent means off.",
		Example: `{"allowed_sources": ["198.51.100.20"], "users": [{"name": "nms", "auth_password_file": "/etc/osbc-snmp-keys/nms-auth.secret", "priv_password_file": "/etc/osbc-snmp-keys/nms-priv.secret"}]}`,
	},
	"snmp.port": {
		Help:    "The UDP port of the agent on the management link: 161 (the default), or 1024 to 65535. The firewall opens it for the allowed sources only.",
		Example: `161`,
	},
	"snmp.allowed_sources": {
		Help:    "The monitoring systems that may ask: addresses or networks (CIDR), 1 to 64. Required. Anybody else is dropped by the firewall and gets no answer. A network wider than /8 (IPv4) or /32 (IPv6) is refused.",
		Example: `["198.51.100.20", "10.0.0.0/24"]`,
	},
	"snmp.users": {
		Help:    "The SNMPv3 users of the agent, 1 to 8. Each may read all values and change none.",
		Example: `[{"name": "nms", "auth_password_file": "/etc/osbc-snmp-keys/nms-auth.secret", "priv_password_file": "/etc/osbc-snmp-keys/nms-priv.secret"}]`,
	},
	"snmp.users[].name": {
		Help:    "The user name (security name) as it is entered in the monitoring system: letters, digits and . _ @ -, at most 32 characters.",
		Example: `"nms"`,
	},
	"snmp.users[].auth": {
		Help:    "The authentication protocol: sha256 (the default), sha384 or sha512. The encryption is always AES-128. MD5, SHA-1 and DES are not offered.",
		Example: `"sha256"`,
		Choices: []string{"sha256", "sha384", "sha512"},
	},
	"snmp.users[].auth_password_file": {
		Help:    "The file with the authentication password (12 characters or more): upload it with the button, on each node of a pair. The configuration holds only its path.",
		Example: `"/etc/osbc-snmp-keys/nms-auth.secret"`,
	},
	"snmp.users[].priv_password_file": {
		Help:    "The file with the encryption (privacy) password (12 characters or more, not the authentication password): upload it with the button, on each node of a pair.",
		Example: `"/etc/osbc-snmp-keys/nms-priv.secret"`,
	},
	"snmp.shared_address": {
		Help:    "When on, the active node of a pair answers on the shared management address (ha.management_vip) too. It answers with its own engine ID, so after a takeover the monitoring system meets another engine there and may report an error until it finds the new engine. Off (the default) is right for monitoring both nodes by their own addresses.",
		Example: `false`,
	},
	"snmp.contact": {
		Help:    "Who looks after this SBC, shown to the monitoring system as sysContact. Plain text, at most 128 characters.",
		Example: `"NOC, +1 555 0100"`,
	},
	"snmp.location": {
		Help:    "Where this SBC is, shown to the monitoring system as sysLocation. Plain text, at most 128 characters. Both nodes of a pair show the same text.",
		Example: `"Data center 1, rack 4"`,
	},
	"monitoring": {
		Help:    "Where the operator's monitoring is, for the management interface only: it changes nothing about calls. Absent means none.",
		Example: `{"grafana_url": "https://grafana.example.com:3000", "demo_history": false}`,
	},
	"monitoring.grafana_url": {
		Help:    "The address of the Grafana that shows the prebuilt dashboards on the Metrics page (Dashboards): https, or http only for localhost, 127.0.0.1 and ::1; a host, an optional port and an optional path prefix. No credentials, query or fragment. The management page may frame this one origin and no other. Grafana must allow embedding (allow_embedding = true). Empty shows the setup help and the downloads instead.",
		Example: `"https://grafana.example.com:3000"`,
	},
	"monitoring.demo_history": {
		Help:    "WARNING: true fills the history of the Metrics page's charts with generic EXAMPLE numbers (a day of them), so that the five dashboards can be seen with data on a service that has just started. They are not measured on this SBC: the page says so and marks where the example part ends. They are in the charts only, never in the exports, the alarms or the counters. Off (the default) shows only what this service has measured since it started. Changing it takes effect at the next sample (within 15 seconds of the commit); turning it off takes the example numbers out again.",
		Example: `false`,
	},
	"logging.retention_days": {
		Help:    "The age in days at which old journal entries are removed, 7 to 3650. 0 means 30. The journal's size limits apply as well, and whichever is reached first removes the oldest entries.",
		Example: `30`,
	},
	"cdr": {
		Help:    "The call detail records of this node: one record for each call that reaches the SBC, kept in files on its disk (docs/CDR.md). Absent means records are made and kept 90 days, at most 512 MB.",
		Example: `{"retention_days": 90, "max_total_mb": 512, "file_mb": 16, "fsync": "batch"}`,
	},
	"cdr.enabled": {
		Help:    "false switches the records off: no record is captured or kept. Absent means on. Turning it off does not remove the files already there; they go with the retention.",
		Example: `true`,
	},
	"cdr.retention_days": {
		Help:    "The age in days at which a file of records is removed, 1 to 3650. 0 means 90. Records hold phone numbers: keep them no longer than the agency's policy allows.",
		Example: `90`,
	},
	"cdr.max_total_mb": {
		Help:    "The most the records of this node may take on disk, 16 to 65536 megabytes. 0 means 512. When it is reached the oldest files are removed first, whatever their age.",
		Example: `512`,
	},
	"cdr.file_mb": {
		Help:    "The size at which the open file of records is closed and a new one made, 1 to 256 megabytes, at most half of max_total_mb. 0 means 16.",
		Example: `16`,
	},
	"cdr.fsync": {
		Help:    "When records are forced to disk: batch (once for each batch, about once a second: the default), always (after every record) or none (the operating system decides; records can be lost in a power failure).",
		Example: `"batch"`,
		Choices: []string{"batch", "always", "none"},
	},
}
