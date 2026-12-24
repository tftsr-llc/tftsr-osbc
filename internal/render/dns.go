// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Host names (docs/CONFIG.md). A process that handles a packet never asks a name server: Kamailio's own resolver waits for one that does not answer (five
// seconds, twice), and sixteen calls for such a name hold every worker, so that the SBC answers nobody. Instead:
//
//   - a timer process runs a generated script (osbc-dns.sh), which looks up every name of the configuration with getent and puts the address of each name the SBC
//     sends to into Kamailio's own DNS cache. Everything that sends to such a name (calls, requests inside a call, the probes of the TLS trunks, a capture feed)
//     goes on sending to the NAME, so the Request-URI, the server name of TLS and the check of the certificate are as they were; only the address comes from the cache;
//   - Kamailio's resolver has no name server (dns_servers_no=0): a name that is not in the cache fails at once;
//   - a lookup that fails takes nothing away: the last known address is used for dnsKeepSeconds, and is kept in a file, so that a restart during an outage of DNS
//     has it too;
//   - a call for a trunk whose name has no address goes to the next destination, or gets a 503 (dnsGate).

const (
	// DNSScriptPath is where the generated host-name resolver is installed on the SBC.
	DNSScriptPath = "/etc/kamailio/osbc-dns.sh"
	// DNSStatePath is where the resolver keeps the addresses it found: they survive a restart of the service and of the host. The directory is the service user's
	// (packaging/sbc/osbc-tmpfiles.conf).
	DNSStatePath = "/var/lib/osbc-dns/addresses"

	// dnsTickMS is how often the resolver's timer process looks whether it has something to do; the last known addresses are loaded at its first look.
	dnsTickMS = 200
	// dnsKeepSeconds is how long a name that does not resolve keeps its last known address: longer than an outage of DNS lasts, and short enough that a carrier
	// whose name was given up is not called at an address that is by then someone else's. The alarm trunk.dns stands all that time.
	dnsKeepSeconds = 7 * 24 * 3600
	// dnsTrustSeconds is how long an address a name resolved to is trusted as a source of calls after the last lookup that gave it.
	dnsTrustSeconds = 3600
)

// DNSScriptTools are the programs osbc-dns.sh runs (shell builtins aside). The image build checks that every
// one is installed (packaging/sbc/Containerfile) and a test keeps this list equal to what the script uses.
var DNSScriptTools = []string{"sh", "xargs", "timeout", "getent", "grep", "head", "sort", "awk", "logger", "kamcmd", "date", "mv", "sync"}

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
	return sortedNames(out)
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
	return sortedNames(append(sentNames(c), trustedNames(c)...))
}

// relayByName says whether the media relay is configured by a name that only DNS may know (localhost is in every hosts file).
func relayByName(c config.Config) bool {
	h := HostKey(relayHost(c))
	return h != "" && h != "localhost"
}

// dnsFamilies are the families of addresses the SBC can send to, in the order they are preferred: those of its listeners, IPv4 first, as Kamailio looks them up.
func dnsFamilies(c config.Config) string {
	four, six := "", ""
	for _, a := range c.Listen.All() {
		if strings.Contains(a, ":") {
			six = "6"
		} else {
			four = "4"
		}
	}
	return four + six
}

// dnsGate is the statement in the setup of a trunk with a host name that passes the call on, or refuses it, while no address of the name is known: the send would
// fail at once, and tm would answer the caller 478 itself, with no failure route to move the call on. It stands ahead of the limits of the trunk: a call that
// cannot be sent is not counted against them.
func dnsGate(c config.Config, t config.Trunk) string {
	name := HostKey(t.Host)
	if name == "" {
		return ""
	}
	return fmt.Sprintf("\t\tif ($sht(dnsname=>%[1]s) == $null || $sht(dnsname=>%[1]s) == 3) {\n%[2]s\t\t\troute(DNS_NONE);\n\t\t\tsl_send_reply(\"503\", \"Service Unavailable\");\n\t\t\texit;\n\t\t}\n",
		name, overflowSnippet(c, t, "\t\t\t"))
}

// dnsRoutes are the routes of the resolver's timer and of the refusal, or nothing without host names.
func dnsRoutes(c config.Config) string {
	if len(dnsNames(c)) == 0 {
		return ""
	}
	return fmt.Sprintf(`
# route[DNS_TICK]: the one timer process that runs the generated resolver script. At its first look it loads the last known addresses from the file, at the second it
# looks the names up (with little time for each); then every 2 s until every name has an address (30 tries), and every 30 s. The pauses are counted in looks, not read from the clock, which may jump.
route[DNS_TICK] {
	if ($sht(dnsctl=>tries) == $null) {
		$sht(dnsctl=>tries) = 0;
		exec_avp("sh %[1]s last", "$avp(dnsn)");
		$avp(dnsn) = $null;
		return;
	}
	if ($sht(dnsctl=>wait) != $null && $sht(dnsctl=>wait) > 0) {
		$var(w) = $sht(dnsctl=>wait) - 1;
		$sht(dnsctl=>wait) = $var(w);
		return;
	}
	$avp(dnsn) = $null;
	$var(tries) = $sht(dnsctl=>tries);
	if ($var(tries) == 0) {
		exec_avp("sh %[1]s quick", "$avp(dnsn)");
		$sht(dnsctl=>tries) = 1;
	} else {
		exec_avp("sh %[1]s", "$avp(dnsn)");
	}
	if ($avp(dnsn) == "ok" || $var(tries) >= 30) {
		$sht(dnsctl=>wait) = %[2]d;
	} else {
		$var(tries) = $var(tries) + 1;
		$sht(dnsctl=>tries) = $var(tries);
		$sht(dnsctl=>wait) = %[3]d;
	}
	$avp(dnsn) = $null;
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
`, DNSScriptPath, 30000/dnsTickMS-1, 2000/dnsTickMS-1)
}

// dnsScript is the resolver Kamailio runs in a timer process. The names are validated configuration (letters, digits, dots and hyphens, never starting with a hyphen).
func dnsScript(c config.Config) string {
	return strings.NewReplacer(
		"@TRUST@", strings.Join(trustedNames(c), " "),
		"@SEND@", strings.Join(sentNames(c), " "),
		"@FAMILIES@", dnsFamilies(c),
		"@STATE@", DNSStatePath,
		"@KEEP@", strconv.Itoa(dnsKeepSeconds),
		"@TRUSTED@", strconv.Itoa(dnsTrustSeconds),
	).Replace(dnsScriptText)
}

// dnsScriptText: the shell looks the names up, awk decides, one kamcmd carries out what it decided. A test reads the programs the shell runs, and the one awk runs.
const dnsScriptText = `#!/bin/sh
# Generated by tftsr-osbc. Do not edit: changes are overwritten.
# Finds the addresses of the host names of the configuration and gives them to Kamailio: those of the names that may send calls go to the table dnstrusted (an
# entry lapses an hour after the last lookup that gave it), and one address of each name the SBC sends to goes to Kamailio's DNS cache. A name that does not
# resolve keeps its last known address for $keep seconds, over a restart too ($state). With the argument "last" nothing is looked up: the known ones are loaded.
# Prints ok when every name the SBC sends to has an address and every other name resolved.
cap=4096
keep=@KEEP@
trusted=@TRUSTED@
families=@FAMILIES@
state=@STATE@
trust="@TRUST@"
send="@SEND@"
mode="${1:-lookup}"
# "quick" is the first lookup after a start: 2 s for a name, so that a dead one does not keep the others waiting.
limit=10
if [ "$mode" = quick ]; then
	mode=lookup
	limit=2
fi
now=$(date +%s)
# The first name server may be dead and the second alive: the time for one lookup is enough to ask three.
export RES_OPTIONS="timeout:2 attempts:2"
# 64 at a time (a dead name costs its 6 to 10 s once, not once per name in a row), one line for each name: "f NAME ADDRESS...", at most 64 addresses. Of what getent prints
# ("ADDRESS STREAM NAME", then the same address as DGRAM and RAW) the word before each STREAM is taken, by the shell itself: with a thousand names every program counts.
found=""
if [ "$mode" = lookup ]; then
	found=$(printf '%s\n' $trust $send | sort -u | xargs -n 1 -P 64 sh -c '
	set -f
	line="f $1"
	n=0
	ip=""
	for word in $(timeout -k 1 "$0" getent ahosts "$1" 2>/dev/null); do
		if [ "$word" = STREAM ]; then
			line="$line $ip"
			n=$((n + 1))
			[ "$n" -lt 64 ] || break
		fi
		ip=$word
	done
	echo "$line"' "$limit")
fi
# The file: "k NAME LASTGOOD STATUS SINCE CHANGES ADDRESS-IN-USE ADDRESS...". LASTGOOD is the time of the last lookup that gave an address (it may be ten minutes
# old: the file is not written for that alone), SINCE the time the address in use was taken, CHANGES how often it changed, "-" stands for no address.
out=$({
	printf 't %s\n' $trust
	printf 's %s\n' $send
	head -c 4000000 "$state" 2>/dev/null | grep "^k "
	printf '%s\n' "$found"
} | awk -v now="$now" -v mode="$mode" -v cap="$cap" -v keep="$keep" -v trusted="$trusted" -v fam="$families" -v new="$state.new" '
function valid(ip) {
	if (ip == "0.0.0.0" || ip == "::") return 0
	if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 4
	if (ip ~ /^[0-9a-fA-F:.]+$/ && ip ~ /:/) return 6
	return 0
}
function usable(ip, f) { f = valid(ip); return f && index(fam, f) ? f : 0 }
function type(ip) { return valid(ip) == 6 ? "aaaa" : "a" }
function say(text) {
	print "osbc-dns: " text > "/dev/stderr"
	print text | "logger -t osbc-dns 2>/dev/null"
}
function number(x) { return x ~ /^[0-9]+$/ && length(x) < 12 }
# the addresses of the list that are usable or, for a name nothing is sent to, valid
function pick(list, sends, v, i, m, out) {
	m = split(list, v, " ")
	out = ""
	for (i = 1; i <= m; i++) if (sends ? usable(v[i]) : valid(v[i])) out = out (out == "" ? "" : " ") v[i]
	return out
}
function has(list, ip) { return index(" " list " ", " " ip " ") > 0 }
function same(a, b, v, i, m) {
	if (length(a) != length(b)) return 0
	m = split(a, v, " ")
	for (i = 1; i <= m; i++) if (!has(b, v[i])) return 0
	return 1
}
$1 == "t" || $1 == "s" {
	if (NF < 2) next
	if ($1 == "t") trusts[$2] = 1; else sends[$2] = 1
	if (!($2 in known)) { known[$2] = 1; order[++count] = $2 }
	next
}
$1 == "k" {
	if (!($2 in known) || NF < 7 || !number($3) || $4 !~ /^[123]$/ || !number($5) || !number($6)) next
	n = $2
	list = ""
	for (i = 8; i <= NF && i <= 71; i++) list = list " " $i
	was[n] = 1; good[n] = $3 + 0; status[n] = $4; since[n] = $5 + 0; changes[n] = $6 + 0
	use[n] = usable($7) ? $7 : "-"
	ips[n] = pick(list)
	next
}
$1 == "f" {
	n = $2
	list = ""
	for (i = 3; i <= NF; i++) list = list " " $i
	all[n] = pick(list)
	next
}
END {
	trust = 0
	# the addresses that may send calls: the first of every name, then the second of every name, ... so that a cut at the cap takes every name its last ones
	for (rank = 1; rank <= 64; rank++) for (j = 1; j <= count; j++) {
		n = order[j]
		left = trusted
		list = all[n]
		if (mode == "last") { left = trusted - (now > good[n] ? now - good[n] : 0); list = left > 0 ? ips[n] : "" }
		if (!(n in trusts) || split(list, v, " ") < rank || (v[rank] in stored)) continue
		if (++trust > cap) { if (trust == cap + 1) say("more than " cap " addresses, the rest are not trusted"); continue }
		stored[v[rank]] = 1
		if (mode == "last") print "htable.setxs dnstrusted s:" v[rank] " s:1 " left
		else print "htable.sets dnstrusted s:" v[rank] " s:1"
	}
	complete = 1
	for (j = 1; j <= count; j++) {
		n = order[j]
		s = (n in sends)
		before = (n in was) ? status[n] : 0
		old = (n in was) ? use[n] : "-"
		got = pick(all[n], s)
		write = !(n in was)
		if (got != "") {
			if (!same(all[n], ips[n]) || now - good[n] > 600 || now < good[n]) write = 1
			ips[n] = all[n]; good[n] = now; st = 1
		} else {
			age = now > good[n] ? now - good[n] : 0
			if (!(n in was) || !good[n] || age >= keep) { good[n] = 0; ips[n] = ""; st = 3 } else st = 2
		}
		# the address in use stays while the name still has it, for five minutes at least; then the order of the answer counts, as a cache would have it
		take = "-"
		if (s) {
			list = pick(ips[n], 1)
			if (st == 2 && old != "-") take = old
			else if (list != "") {
				split(list, v, " ")
				take = v[1]
				for (i = 1; i in v; i++) if (usable(v[i]) == substr(fam, 1, 1)) { take = v[i]; break }
				if (old != "-" && has(list, old) && usable(old) == usable(take) && now >= since[n] && now - since[n] < 300) take = old
			}
			if (take == "-") st = 3
			if (take != old) { since[n] = now; if (old != "-") changes[n]++; write = 1 }
			life = keep - (now > good[n] ? now - good[n] : 0)
			if (take == "-") {
				if (old != "-") print "dns.delete_" type(old) " s:" n
			} else {
				# Kamailio keeps every address a name ever had in its entry, and has room for 255: the entry is made anew now and then
				if (take != old && changes[n] % 64 == 63) print "dns.delete_" type(take) " s:" n
				# the new one first, then the old one ends: no moment without an address
				print "dns.add_" type(take) " s:" n " " life " s:" take " 0"
				if (take != old && old != "-") print "dns.add_" type(old) " s:" n " 0 s:" old " 0"
			}
			print "htable.seti dnsname s:" n " " st
		}
		use[n] = take
		if (st != 1) complete = 0
		if (st != before) {
			write = 1
			if (st == 2 && mode != "last") say(n " did not resolve, its last known address is used")
			if (st == 3 && mode != "last") say(n " did not resolve" (s ? ", and no address is known: nothing can be sent to it" : ""))
			if (st == 1 && before > 1) say(n " resolves again")
		}
		status[n] = st
		if (write) dirty = 1
	}
	print (complete ? "#ok" : "#incomplete")
	if (mode == "last" || !dirty) exit
	for (j = 1; j <= count; j++) {
		n = order[j]
		print "k", n, good[n], status[n], since[n] + 0, changes[n] + 0, use[n], ips[n] > new
	}
	print "#save"
}')
case "$out" in
*"#save"*) sync "$state.new" 2>/dev/null; mv -f "$state.new" "$state" ;;
esac
# kamcmd takes the commands from its input, one connection for all of them; it says "error:" for one that was refused, and fails when Kamailio cannot be reached
if ! printf '%s\n' "$out" | grep -v "^#" | kamcmd >/dev/null 2>&1; then
	echo "osbc-dns: the signalling service did not take the addresses" >&2
	logger -t osbc-dns "the signalling service did not take the addresses" 2>/dev/null
	echo failed
	exit 0
fi
case "$out" in
*"#ok"*) echo ok ;;
*) echo incomplete ;;
esac
`
