// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
)

// Host names (docs/CONFIG.md). A process that handles a packet never asks a name server: Kamailio's own resolver waits for one that does not answer (five
// seconds, twice), and sixteen calls for such a name hold every worker, so that the SBC answers nobody. Instead:
//
//   - a timer process runs the program osbc-dns (internal/hostdns), which looks up every name of the configuration and writes the address of each name the SBC
//     sends to into the table dnsname. A call takes the address from there: the name stays in the Request-URI, in the server name of TLS and in the check of the
//     certificate, and the address the call was sent to is its destination until it ends, whatever the name resolves to later;
//   - the address goes into Kamailio's own DNS cache too, for what is sent without the script: a capture feed, and the BYE to a peer whose Contact has the name;
//   - Kamailio's resolver has no name server (dns_servers_no=0): a name that is not in the cache fails at once;
//   - a lookup that fails takes nothing away: the last known address is used for hostdns.Keep, and is kept in a file, so that a restart during an outage of DNS
//     has it too, before the first packet is read;
//   - when a name moved within the hour before the servers fell silent, nobody can tell a carrier that moved from a forged answer: a call that the new address does
//     not take goes to the old one (table dnsold, route[DNS_OLD]);
//   - a call for a trunk whose name has no address goes to the next destination, or gets a 503 (dnsGate).

const (
	// DNSNamesPath is where the list of the names is installed on the SBC, and DNSProgram what reads it.
	DNSNamesPath = "/etc/kamailio/osbc-dns.json"
	DNSProgram   = "/usr/sbin/osbc-dns"

	// dnsTickMS is how often the resolver's timer process looks whether it has something to do.
	dnsTickMS = 200
	// dnsRunSeconds ends a run from the outside (the program ends itself before): the timer process waits for it, and there is only one.
	dnsRunSeconds = 170
	// dnsKnownSeconds is how long the start of the service may wait for the last known addresses.
	dnsKnownSeconds = 10
	// dnsWaitSeconds is how long a caller over UDP is left to repeat an INVITE for a name that was not looked up yet (only after a start with no known address).
	dnsWaitSeconds = 5
)

// HostKey is a host name as the resolver and its table write it, or "" for an address. Names are compared in lower case: Kamailio's cache does so too.
func HostKey(host string) string {
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return ""
	}
	return strings.ToLower(host)
}

// sentNames are the host names the SBC sends to, sorted, each once: those of the trunks (one with alternate addresses has an address) and of the capture feeds.
func sentNames(c config.Config) []string {
	var out []string
	for _, t := range c.Trunks {
		out = append(out, HostKey(t.Host))
	}
	if c.Capture != nil {
		for _, f := range c.Capture.Feeds {
			if f.SIP {
				host, _, _ := config.CaptureHostPort(f.Address)
				out = append(out, HostKey(host))
			}
		}
	}
	return sortedNames(append(out, destinationNames(c)...))
}

// trustedNames are the host names whose addresses may send calls.
func trustedNames(c config.Config) []string {
	var out []string
	for _, h := range c.Plan().Hosts() {
		out = append(out, HostKey(h))
	}
	return sortedNames(out)
}

func sortedNames(names []string) []string {
	names = slices.DeleteFunc(names, func(n string) bool { return n == "" })
	slices.Sort(names)
	return slices.Compact(names)
}

// dnsNames are all the names the resolver looks up.
func dnsNames(c config.Config) []string {
	return sortedNames(slices.Concat(sentNames(c), trustedNames(c), boundNames(c)))
}

// relayByName says whether the media relay is configured by a name that only DNS may know (localhost is in every hosts file).
func relayByName(c config.Config) bool {
	h := HostKey(relayHost(c))
	return h != "" && h != "localhost"
}

// dnsFamilies are the families of addresses the SBC can send to, in the order they are preferred: those of its listeners, IPv4 first.
func dnsFamilies(c config.Config) []int {
	var out []int
	for _, a := range c.Listen.All() {
		if f := 4; !strings.Contains(a, ":") && !slices.Contains(out, f) {
			out = append(out, f)
		} else if f = 6; strings.Contains(a, ":") && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// dnsGate is the statement in the setup of a trunk with a host name that takes the address calls to it go to, in $var(dnsa), and passes the call on, or refuses it,
// while none is known. It stands ahead of the limits of the trunk: a call that cannot be sent is not counted against them. A name that was not looked up yet is
// not one without an address: with no other destination the caller waits for it (route[DNS_WAIT]).
func dnsGate(c config.Config, t config.Trunk) string {
	name := HostKey(t.Host)
	if name == "" {
		return ""
	}
	const refuse = "\t\t\tsl_send_reply(\"503\", \"Service Unavailable\");\n\t\t\texit;\n\t\t}\n"
	next := overflowSnippet(c, t, "\t\t\t")
	return fmt.Sprintf("\t\tif ($sht(dnsname=>%[1]s) == $null) {\n%[2]s"+dnsWait+refuse+
		"\t\t$var(dnsa) = $sht(dnsname=>%[1]s);\n\t\t$var(dnsk) = \"%[1]s\";\n\t\tif ($var(dnsa) =~ \"^%[3]s$\") {\n%[2]s\t\t\troute(DNS_NONE);\n"+refuse, name, next, hostdns.NoAddress)
}

// dnsWait is not in the setup of a trunk in a failure route: there the caller has its transaction, and the call goes on or fails.
const dnsWait = "\t\t\troute(DNS_WAIT);\n"

// trunkURI is the expression of the URI calls to a trunk are sent to: its address, or the one dnsGate took for its name.
func trunkURI(t config.Trunk) string {
	if HostKey(t.Host) == "" {
		return fmt.Sprintf("\"sip:%s;transport=%s\"", hostPort(t), t.Transport)
	}
	return fmt.Sprintf("\"sip:\" + $var(dnsa) + \":%d;transport=%s\"", t.Port, t.Transport)
}

// named says whether a trunk has a host name, and namedTLS whether one of TLS has.
func named(c config.Config) bool {
	return slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool { return HostKey(t.Host) != "" })
}

func namedTLS(c config.Config) bool {
	return slices.ContainsFunc(tlsTrunks(c), func(t config.Trunk) bool { return HostKey(t.Host) != "" })
}

// dnsOldRoutes find the second address of a call to a trunk with a host name, and move the call there, or nothing without such a trunk.
func dnsOldRoutes(c config.Config) string {
	if !named(c) {
		return ""
	}
	tls := ""
	if namedTLS(c) {
		tls = `	# (a TLS trunk is called only where its certificate was seen, at either address)
	if ($var(dnsh) != "" && $dP =~ "^tls$") {
		$var(tk) = $var(trunkid) + "|" + $var(dnsh);
		if ($sht(tlsok=>$var(tk)) == $null) {
			$var(dnsh) = "";
		}
	}
`
	}
	out := `
# route[DNS_OLD]: $var(dnsh) is the address (as in a URI) that a call which has just been set up for the trunk $var(trunkid) goes to when the one in $du does not
# take it, and $var(dnsu) its URI; both are empty when there is none. $var(dnsk) is the trunk's host name.
route[DNS_OLD] {
	$var(dnsh) = "";
	$var(dnsu) = "";
	if (!($var(dnsk) =~ ".") || $sht(dnsold=>$var(dnsk)) == $null) {
		return;
	}
	$var(dnsh) = "" + $sht(dnsold=>$var(dnsk));
` + tls + `	if ($var(dnsh) =~ ".") {
		$var(dnsu) = "sip:" + $var(dnsh) + ":" + $dp + ";transport=" + $dP;
	}
}

# route[DNS_MOVE]: the call goes to the old address of its trunk. It keeps its place in the call counts, its media session and all that was set up for the trunk.
route[DNS_MOVE] {
	$dlg_var(dnsat) = $dlg_var(dnsh);
	$du = $dlg_var(dnsu);
	$dlg_var(dnsu) = $null;
	$dlg_var(dnsh) = $null;
	$dlg_var(to_trunk) = $du;
	# (the address the trunk's requests come from is learned from the first answer: a refusal of the new address was none of the call)
	$dlg_var(trunk_ip) = $null;
	$var(sk) = "dns_old_address";
	route(STAT_INC);
	route(LOG_OK_R);
	if ($var(logok) == 1) {
		xlog("L_WARN", "call $ci: trunk $dlg_var(trunk_id) does not answer at the address its name moved to shortly before DNS fell silent, trying the one before, $du\n");
	}
}
`
	if namedTLS(c) {
		out += `
# route[DNS_TLS]: the trunk $var(trunkid) has shown no certificate at the address in $var(dnsa). When it has shown one at the address before, the call goes there.
route[DNS_TLS] {
	if ($sht(dnsold=>$var(dnsk)) == $null) {
		return;
	}
	$var(tk) = $var(trunkid) + "|" + $sht(dnsold=>$var(dnsk));
	if ($sht(tlsok=>$var(tk)) != $null) {
		$var(dnsa) = $sht(dnsold=>$var(dnsk));
		$var(dnsk) = "";
	}
}
`
	}
	return out
}

// dnsRoutes are the routes of the resolver's timer and of the refusal, or nothing without host names.
func dnsRoutes(c config.Config) string {
	if len(dnsNames(c)) == 0 {
		return ""
	}
	lost := ""
	if c.LoST != nil {
		// the repeated INVITE is handed to a worker again: the first one is not known any more
		lost = "\t\t\tif ($var(lheld) == 1) {\n\t\t\t\t$var(lraw) = $ci + \"|\" + $via0(branch) + \"|\" + $si;\n\t\t\t\t$var(lk) = $(var(lraw){s.md5});\n\t\t\t\t$sht(lostq=>$var(lk)) = $null;\n\t\t\t}\n"
	}
	bind := ""
	if len(boundNames(c)) > 0 {
		bind = "\t\t\t} else if ($var(dkl) =~ \"^b[|]\") {\n\t\t\t\t$var(dkk) = $var(dkn) + \"::\" + $(var(dkl){s.select,2,|});\n\t\t\t\t$sht(dnsby=>$var(dkk)) = 1;\n\t\t\t\t$shtex(dnsby=>$var(dkk)) = $(var(dkl){s.select,3,|}{s.int});\n"
	}
	return strings.NewReplacer("@LOST@", lost, "@BIND@", bind).Replace(fmt.Sprintf(`
# route[DNS_TICK]: the one timer process that runs the resolver (osbc-dns). At once after the start, then every 2 s until every name has an address (30 tries), then
# every 30 s. The pauses are counted in looks, not read from the clock, which may jump.
route[DNS_TICK] {
	if ($sht(dnsctl=>wait) != $null && $sht(dnsctl=>wait) > 0) {
		$var(w) = $sht(dnsctl=>wait) - 1;
		$sht(dnsctl=>wait) = $var(w);
		return;
	}
	$var(tries) = 0;
	if ($sht(dnsctl=>tries) != $null) {
		$var(tries) = $sht(dnsctl=>tries);
	}
	$avp(dnsn) = $null;
	exec_avp("timeout -k 5 %[2]d %[1]s run %[3]s", "$avp(dnsn)");
	if ($avp(dnsn) =~ "^ok$" || $var(tries) >= 30) {
		$sht(dnsctl=>wait) = %[4]d;
	} else {
		$var(tries) = $var(tries) + 1;
		$sht(dnsctl=>tries) = $var(tries);
		$sht(dnsctl=>wait) = %[5]d;
	}
	$avp(dnsn) = $null;
}

# route[DNS_KNOWN]: at the start, before any packet is read, the last known addresses are taken from the file of the resolver, one a line: s, the name,
# the address as it is written in a URI, the address, a or aaaa and the seconds for a name calls go to; o, the name and the address before it moved; t, the address and the seconds for one that may send calls
# (between them a "|"). Line n is in the avp n. (Two loops: a loop of
# this script ends after 100 rounds.)
route[DNS_KNOWN] {
	exec_avp("timeout -k 1 %[6]d %[1]s known %[3]s");
	$var(dki) = 1;
	$var(dko) = 0;
	while ($var(dko) < 90) {
		$var(dko) = $var(dko) + 1;
		$var(dkj) = 0;
		while ($var(dkj) < 90) {
			$var(dkj) = $var(dkj) + 1;
			if ($avp($var(dki)) == $null) {
				return;
			}
			$var(dkl) = $avp($var(dki));
			$avp($var(dki)) = $null;
			$var(dki) = $var(dki) + 1;
			$var(dkn) = $(var(dkl){s.select,1,|});
			if ($var(dkl) =~ "^t[|]") {
				$sht(dnstrusted=>$var(dkn)) = 1;
				$shtex(dnstrusted=>$var(dkn)) = $(var(dkl){s.select,2,|}{s.int});
@BIND@			} else if ($var(dkl) =~ "^o[|]") {
				$sht(dnsold=>$var(dkn)) = $(var(dkl){s.select,2,|});
			} else if ($var(dkl) =~ "^s[|]") {
				$sht(dnsname=>$var(dkn)) = $(var(dkl){s.select,2,|});
				jsonrpc_exec('{"jsonrpc":"2.0","id":1,"method":"dns.add_$(var(dkl){s.select,4,|})","params":["$var(dkn)",$(var(dkl){s.select,5,|}),"$(var(dkl){s.select,3,|})",0]}');
			}
		}
	}
}

# route[DNS_WAIT]: a call for a trunk whose name was not looked up yet, with no other destination: the first moment after a start with no known address. Over UDP the
# caller gets no answer and repeats the INVITE after half a second, for %[7]d s at most; over TCP and TLS nothing is repeated, so it is told to try again.
route[DNS_WAIT] {
	if ($proto =~ "^udp$") {
		$var(dwk) = $(ci{s.md5});
		if ($sht(dnswait=>$var(dwk)) == $null) {
			$sht(dnswait=>$var(dwk)) = $Ts;
		}
		$var(dwa) = $Ts - $sht(dnswait=>$var(dwk));
		if ($var(dwa) >= 0 && $var(dwa) < %[7]d) {
@LOST@			exit;
		}
	}
	append_to_reply("Retry-After: 1\r\n");
	route(DNS_NONE);
}

# route[DNS_NONE]: a call for the trunk $var(trunkid) is refused because no address of its host name is known.
route[DNS_NONE] {
	route(LOG_OK_T);
	if ($var(logok) == 1) {
		xlog("L_WARN", "trunk $var(trunkid): no address is known for its host name, call refused\n");
	}
	$var(sk) = "dns_refused";
	route(STAT_INC);
	# of the emergency class, or a dialled emergency number
	if (isflagset(2) || isflagset(5)) {
		$var(sk) = "dns_refused_emergency";
		route(STAT_INC);
	}
}
`, DNSProgram, dnsRunSeconds, DNSNamesPath, 30000/dnsTickMS-1, 2000/dnsTickMS-1, dnsKnownSeconds, dnsWaitSeconds))
}

// dnsConfig is the file of the resolver.
func dnsConfig(c config.Config) string {
	f := hostdns.Config{Trust: trustedNames(c), Send: sentNames(c), Bind: boundNames(c), Families: dnsFamilies(c)}
	for _, a := range c.Listen.All() {
		if ip, err := netip.ParseAddr(a); err == nil {
			f.Own = append(f.Own, ip.Unmap())
		}
	}
	b, err := json.MarshalIndent(f, "", "\t")
	if err != nil {
		panic(err) // strings, numbers and addresses
	}
	return string(b) + "\n"
}
