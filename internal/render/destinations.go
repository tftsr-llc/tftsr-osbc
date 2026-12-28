// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Calls to elements of proxy sets (config/destinations.go). The elements are more addresses of the trunk's dispatcher set, after its own and its alternates, so
// they are probed, failed over and, on a TLS trunk, checked by certificate as alternates are (failover.go, tls_probe.go). What differs is here:
//
//   - an element that is a host name is never looked up by the dispatcher or by a process with a call: osbc-dns looks it up, the list entry says not to resolve it
//     (flag 16) and starts it out of service, a probe that is answered brings it in, and a call is sent to the address the name has then (route[ALT_RURI]);
//   - a UDP or TCP trunk with no alternates was never probed without the choice, and every call was sent to it. So its own address is in the list a second
//     time, last and never probed (lastMark): a call whose probes say nothing answers still goes there, and it is never left with fewer addresses than before;
//   - the address that answers a call is kept for the call (trunk_dyn), so that taking an element away does not refuse the far side of a call that is up.

// lastMark is the URI parameter that tells the unprobed second entry of a trunk's own address from the probed first one.
const lastMark = ";osbc=last"

// Flags of a destination in dispatcher.list (the module's DS_* bits).
const (
	dsInactive = 1
	dsProbed   = 8
	dsNoDNS    = 16
)

// hasDestinations says whether any trunk sends calls to elements of proxy sets.
func hasDestinations(c config.Config) bool {
	return slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool { return len(c.ProxyDestinations(t)) > 0 })
}

// lastResort says whether the trunk of this name has its own address a second time, unprobed (see above). A trunk with alternates was refused a call when all
// of them were down, with or without the choice. A TLS trunk is only ever called where its certificate was seen, with or without it.
func lastResort(c config.Config, name string) bool {
	i := slices.IndexFunc(c.Trunks, func(t config.Trunk) bool { return t.Name == name })
	return i >= 0 && c.Trunks[i].Transport != "tls" && len(c.Trunks[i].Alternates) == 0 && len(c.ProxyDestinations(c.Trunks[i])) > 0
}

// destinationNames are the host names calls are sent to as elements of proxy sets.
func destinationNames(c config.Config) []string {
	var out []string
	for _, t := range c.Trunks {
		for _, d := range c.ProxyDestinations(t) {
			if n := HostKey(d.Host); n != "" {
				out = append(out, n)
			}
		}
	}
	return sortedNames(out)
}

// nameURIs are the URIs, as the dispatcher list writes them, of the destinations that are host names and are probed with an OPTIONS by DSPROBE (not TLS).
func nameURIs(trunks []config.Trunk) []string {
	var out []string
	for _, t := range trunks {
		if t.Transport == "tls" {
			continue
		}
		for i, uri := range t.CheckedAddresses() {
			if i > 0 && HostKey(t.Alternates[i-1].Host) != "" {
				out = append(out, uri)
			}
		}
	}
	return out
}

// namesUp is the part of route[DSREPLY] that brings in a destination that is a host name: it starts out of service, with no miss to recover from.
func namesUp(trunks []config.Trunk) string {
	uris := nameURIs(trunks)
	if len(uris) == 0 {
		return ""
	}
	tests := make([]string, len(uris))
	for i, u := range uris {
		tests[i] = fmt.Sprintf("$var(dsu) == \"%s\"", u)
	}
	return fmt.Sprintf("\t# a host name is out of service until a probe of it was answered\n\tif (%s) {\n\t\t$var(dsst) = \"a\";\n\t\troute(DSSET);\n\t}\n", strings.Join(tests, " || "))
}

// destinationSelected is what follows the dispatcher's choice on a trunk that has its own address a second time (lastResort). An emergency call tries that
// address first, probes or not, as without the choice; the elements the probes say are up follow it. With none of them there is nothing to move to, and the
// call is not treated as one that can move (no 3 s for a first reply). Then it is noted whether the address is the trunk's own: the second entry of it is then
// not tried again. Such a trunk has no written alternates, so its distribution is failover and the selection is by priority.
func destinationSelected(c config.Config, t config.Trunk) string {
	if !lastResort(c, t.Name) {
		return ""
	}
	own := c.WithDestinations(t).CheckedAddresses()[0]
	// a new $xavp(_dsdst_) goes to the head of the dispatcher's list, the place of the address in use: ds_next_dst drops it and takes the one chosen
	first := fmt.Sprintf("\t\tif (isflagset(2) || isflagset(5)) {\n"+
		"\t\t\tif ($du =~ \"%[2]s\") {\n\t\t\t\t$var(failover) = 0;\n"+
		"\t\t\t} else if ($du != \"%[1]s\") {\n\t\t\t\t$xavp(_dsdst_=>uri) = \"%[1]s\";\n\t\t\t\t$du = \"%[1]s\";\n"+
		"\t\t\t} else if ($xavp(_dsdst_[1]=>uri) =~ \"%[2]s\") {\n\t\t\t\t$var(failover) = 0;\n\t\t\t}\n\t\t}\n", own, lastMark)
	return first + fmt.Sprintf("\t\t$avp(dsprim) = $null;\n\t\tif ($du == \"%s\") {\n\t\t\t$avp(dsprim) = 1;\n\t\t}\n", own)
}

// destinationAddress is the end of route[ALT_RURI] with destinations: what the call is sent to, once the Request-URI has its name.
func destinationAddress(c config.Config) string {
	if !hasDestinations(c) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\t# the trunk's own address a second time (dispatcher.list) is that address\n\tif ($du =~ \"" + lastMark + "\") {\n\t\t$du = \"sip:\" + $dd + \":\" + $dp + \";transport=\" + $dP;\n\t}\n")
	names := destinationNames(c)
	if len(names) > 0 {
		b.WriteString("\t# a host name: the call goes to the address it has now, and stays there until it ends\n")
	}
	for _, n := range names {
		fmt.Fprintf(&b, "\tif ($dd == \"%[1]s\" && $sht(dnsname=>%[1]s) =~ \"[.:]\") {\n\t\t$du = \"sip:\" + $sht(dnsname=>%[1]s) + \":\" + $dp + \";transport=\" + $dP;\n\t\treturn;\n\t}\n", n)
	}
	return b.String()
}

// tlsNameKeys is the part of route[TLSREPLY] for destinations that are host names: an answer comes from an address, its entry in tlsok is under the name.
func tlsNameKeys(t config.Trunk) string {
	var b strings.Builder
	for _, a := range t.Alternates {
		n := HostKey(a.Host)
		if n == "" {
			continue
		}
		at := addresses(config.Trunk{Host: n, Port: a.Port})[0]
		fmt.Fprintf(&b, "\tif ($var(tn) == \"%[1]s\" && $sp == %[4]d && ($si == $sht(dnsname=>%[2]s) || \"[\" + $si + \"]\" == $sht(dnsname=>%[2]s))) {\n\t\t$var(tk) = \"%[1]s|%[3]s\";\n\t}\n", t.Name, n, at, a.Port)
	}
	return b.String()
}
