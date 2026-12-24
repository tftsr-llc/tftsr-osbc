// SPDX-License-Identifier: AGPL-3.0-only

// LoST routing in the configuration (docs/LOST.md).
//
// A call that is routed by location waits for the sidecar, so it is processed by workers of its own: event_route[core:pre-routing], which every process
// that receives SIP runs, hands the INVITE to them, never more at once than there are of them, and a further one is processed where it arrived and goes
// to the default trunk. In its worker the call asks the sidecar first and then runs request_route as every other call does.
package render

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const (
	// lostQueryURL is the sidecar (cmd/osbc-lost); its port is held by osbc-lost.socket and open to the user kamailio only.
	lostQueryURL = "http://127.0.0.1:8095/v1/route"
	// lostQueryTimeoutMS is how long a worker waits for the sidecar, which answers within 1.5 s.
	lostQueryTimeoutMS = 2000
	// lostPlaceSeconds is how long a worker's place is held at most: a script that ends without giving it back frees it then.
	lostPlaceSeconds = 10
	// LoSTConfigFile is the generated name of the sidecar's configuration.
	LoSTConfigFile = "osbc-lost.json"
	// The names the files of the sidecar's TLS context have in its folder (deploy installs the copies under them).
	LoSTCAFile, LoSTCertificateFile, LoSTPrivateKeyFile = "lost-ca.pem", "lost-client.crt", "lost-client.key"
)

// lostTargets are the trunks a call routed by location can take: those with lost_uris and the default one, by name.
func lostTargets(c config.Config) []string {
	if c.LoST == nil {
		return nil
	}
	var out []string
	for _, t := range c.Trunks {
		if len(t.LoSTURIs) > 0 || t.Name == c.LoST.DefaultTrunk {
			out = append(out, t.Name)
		}
	}
	slices.Sort(out)
	return out
}

// lostSidecarConfig is the configuration the sidecar reads: the one the SBC runs, with the files of the TLS context of the LoST servers named as the
// sidecar's own copies are (it has no right to the folder that holds every key of the SBC). It holds no secret.
func lostSidecarConfig(c config.Config) (string, error) {
	c.TLSContexts = slices.Clone(c.TLSContexts)
	for i, t := range c.TLSContexts {
		if t.Name != c.LoST.TLSContext {
			continue
		}
		as := func(p, name string) string {
			if p == "" {
				return ""
			}
			return filepath.Join(filepath.Dir(p), name)
		}
		t.CAFile, t.CertificateFile, t.PrivateKeyFile = as(t.CAFile, LoSTCAFile), as(t.CertificateFile, LoSTCertificateFile), as(t.PrivateKeyFile, LoSTPrivateKeyFile)
		c.TLSContexts[i] = t
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}

// Overflow (docs/LOST.md): a call that the sidecar sent to a trunk goes to default_trunk instead of failing when that trunk cannot take it. Two moments:
//
//   - before anything is sent: the trunk's own refusals (call limit, call rate, no verified certificate, no address up) are not made; the setup is run
//     again for the default trunk (route[DISPATCH] asks itself once, $var(ovf) says it has);
//   - after the INVITE was sent: the trunk answers 408 or 503, or not at all, and has not rung (failure_route[MEDIA_FAIL], route[DISPATCH_OVF]).
//
// Neither happens when the chosen trunk is the default one (there is nowhere to go), to a call that was not routed by location, to a call that is cancelled,
// or to a call that has rung. An emergency call that finds the chosen trunk at its limit ends a regular call on that trunk first when it may (preemption);
// only when there is none to end does it overflow. The overflow itself never ends a call: the default trunk's own admission applies.

// overflowTrunk says whether a call routed by location that is sent to this trunk may overflow: it is a LoST trunk but not the default one.
func overflowTrunk(c config.Config, t config.Trunk) bool {
	return c.LoST != nil && t.Name != c.LoST.DefaultTrunk && slices.Contains(lostTargets(c), t.Name)
}

// overflowOn says whether any trunk can overflow.
func overflowOn(c config.Config) bool {
	for _, t := range c.Trunks {
		if overflowTrunk(c, t) {
			return true
		}
	}
	return false
}

// overflowSnippet is what a trunk's refusal does first (before its counters): the call goes elsewhere if it has somewhere else to go, by its routing
// rule's list (nextSnippet) or by location.
func overflowSnippet(c config.Config, t config.Trunk, in string) string {
	return lostSnippet(c, t, in) + nextSnippet(c, t, in)
}

// lostSnippet: a call routed by location, not yet asked twice, is set up again for the default trunk. The Request-URI is the one the caller sent, not
// the one the chosen trunk's setup made. Empty for a trunk that does not overflow.
func lostSnippet(c config.Config, t config.Trunk, in string) string {
	if !overflowTrunk(c, t) {
		return ""
	}
	return fmt.Sprintf("%[1]sif ($var(lostcall) == 1 && $var(ovf) == 0) {\n%[1]s\t$var(ovf) = 1;\n%[1]s\t$var(sk) = \"lost_overflow_cac\";\n%[1]s\troute(STAT_INC);\n"+
		"%[1]s\troute(LOG_OK_T);\n%[1]s\tif ($var(logok) == 1) {\n%[1]s\t\txlog(\"L_WARN\", \"LoST: trunk %[2]s cannot take the call from $si, it takes the default trunk\\n\");\n%[1]s\t}\n"+
		"%[1]s\t$var(pvneed) = 0;\n%[1]s\t$var(lost) = \"\";\n%[1]s\t$avp(lrt) = $null;\n%[1]s\t$ru = $var(oru);\n%[1]s\troute(DISPATCH);\n%[1]s\treturn;\n%[1]s}\n", in, t.Name)
}

// refusal503 is the statements a trunk's block ends a refused call with.
var refusal503 = regexp.MustCompile(`(?m)^([ \t]*)sl_send_reply\("503", "Service Unavailable"\);\n[ \t]*exit;`)

// pvNeed is what the cap check sets for an emergency call that wants a call ended.
var pvNeed = regexp.MustCompile(`\$var\(pvneed\) = (\d+);`)

// overflowBlock is a trunk's setup as route[DISPATCH_OVF] runs it, in the failure route of a call that was sent to another trunk: where the setup would
// answer the caller it says so in $var(ovfno) and returns (the caller of the route decides), and an emergency call that wants a call ended is not served
// (the preemption belongs to the INVITE's own route, which serves the need left in $var(ovpv); route[LOST_MOVE] refuses it where there is no such route).
func overflowBlock(block string) string {
	block = strings.ReplaceAll(block, dnsWait, "")
	block = refusal503.ReplaceAllString(block, "${1}$$var(ovfno) = 1;\n${1}return;")
	return pvNeed.ReplaceAllString(block, "$$var(ovpv) = ${1};")
}
