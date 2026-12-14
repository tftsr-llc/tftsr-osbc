// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The emergency call and incident identifiers in a running SBC (docs/I3-LOGGING.md): the INVITE at the trunk and the query at the LoST server.

const i3Element = "sbc1.example.com"

var (
	i3Made     = regexp.MustCompile(`<urn:emergency:uid:(callid|incidentid):([0-9a-f]{24}):` + regexp.QuoteMeta(i3Element) + `>;purpose=emergency-(CallId|IncidentId)`)
	i3Purposes = regexp.MustCompile(`(?i)purpose=emergency-(callid|incidentid)`)
)

func startI3(t *testing.T, more ...func(*config.Config)) *sbc {
	t.Helper()
	return startLoST(t, 4, "", nil, func(c *config.Config) {
		c.TLSContexts = []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/logs-ca.pem", CertificateFile: "/etc/osbc/tls/logs.crt", PrivateKeyFile: "/etc/osbc/tls/logs.key"}}
		c.I3Logging = &config.I3Logging{ElementID: i3Element, AgencyID: "county.example.org", TLSContext: "logs",
			Servers: []config.I3LogServer{{URL: "https://log1.example.com/i3"}, {URL: "https://log2.example.com/i3"}}}
		for _, f := range more {
			f(c)
		}
	})
}

// callInfoOf is the Call-Info text the trunk's INVITE carried.
func callInfoOf(t *testing.T, got string) string {
	t.Helper()
	_, info, ok := strings.Cut(got, "callinfo=")
	if !ok || strings.HasPrefix(got, "trunk=none") || strings.HasPrefix(got, "ERROR") {
		t.Fatalf("no INVITE at a trunk: %q", got)
	}
	return info
}

func TestI3IdentifiersInARunningSBC(t *testing.T) {
	s := startI3(t)
	lostLog := func() string {
		out, err := s.exec("cat", "/work/lost.log")
		if err != nil {
			t.Fatalf("the LoST server's log: %v", err)
		}
		return out
	}

	seen := map[string]string{} // every identifier that was made is different: a call's from the incident's, and one call's from another's
	type want struct {
		callMade, incMade bool // the SBC made the identifier
		kept              []string
	}
	for name, w := range map[string]want{
		"none":    {callMade: true, incMade: true},
		"other":   {callMade: true, incMade: true, kept: []string{"https://x.example.com/i"}},
		"valid":   {kept: []string{"urn:emergency:uid:callid:abcdef0123456789:bcf.example.com", "urn:emergency:uid:incidentid:0123456789abcdef:esrp.example.com"}},
		"upper":   {kept: []string{"URN:EMERGENCY:UID:CALLID:ABCDEF0123456789:BCF.EXAMPLE.COM", "URN:EMERGENCY:UID:INCIDENTID:0123456789ABCDEF:ESRP.EXAMPLE.COM"}},
		"one":     {kept: []string{"https://x.example.com/i", "urn:emergency:uid:callid:abcdef0123456789:bcf.example.com", "urn:emergency:uid:incidentid:0123456789abcdef:esrp.example.com"}},
		"callid":  {incMade: true, kept: []string{"urn:emergency:uid:callid:abcdef0123456789:bcf.example.com"}},
		"short":   {callMade: true, incMade: true, kept: []string{"urn:emergency:uid:callid:abc123:bcf.example.com", "urn:emergency:uid:incidentid:inc789:bcf.example.com"}},
		"toolong": {callMade: true, incMade: true, kept: []string{"urn:emergency:uid:callid:" + strings.Repeat("a", 33) + ":bcf.example.com"}},
		"badfqdn": {callMade: true, incMade: true, kept: []string{"urn:emergency:uid:callid:abcdef0123456789:bcf.example.com/x"}},
		"wrong":   {callMade: true, incMade: true, kept: []string{"urn:emergency:uid:callid:abcdef0123456789:bcf.example.com"}},
		"testsos": {callMade: true, incMade: true},
	} {
		got := s.probe("i3-ids:" + name)
		all := callInfoOf(t, got)
		made := map[string]int{}
		for _, m := range i3Made.FindAllStringSubmatch(all, -1) {
			made[m[1]]++
			if prev, dup := seen[m[2]]; dup {
				t.Errorf("the digest %s was made twice (%s, %s)", m[2], prev, name+"/"+m[1])
			}
			seen[m[2]] = name + "/" + m[1]
		}
		if (made["callid"] == 1) != w.callMade || (made["incidentid"] == 1) != w.incMade || made["callid"] > 1 || made["incidentid"] > 1 {
			t.Errorf("%s: made %v, want call=%v incident=%v\n%s", name, made, w.callMade, w.incMade, all)
		}
		for _, k := range w.kept {
			if !strings.Contains(strings.ToLower(all), strings.ToLower(k)) {
				t.Errorf("%s: %q was not kept\n%s", name, k, all)
			}
		}
		// never more than one valid identifier of each kind: a valid one that arrived and one that was made are never both there
		if name == "valid" || name == "upper" || name == "one" {
			if n := len(i3Purposes.FindAllString(got, -1)); n != 2 {
				t.Errorf("%s: %d identifier headers, want the 2 that arrived\n%s", name, n, got)
			}
		}
	}

	if len(seen) < 14 {
		t.Errorf("%d different identifiers made over all cases, want at least 14", len(seen))
	}

	// the LoST server was asked with the settled identifiers: the arrived valid ones, the made ones where there were none
	log := lostLog()
	for _, want := range []string{
		`callId="urn:emergency:uid:callid:abcdef0123456789:bcf.example.com"`,
		`incidentTrackingId="urn:emergency:uid:incidentid:0123456789abcdef:esrp.example.com"`,
		`:` + i3Element + `"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("no LoST query holds %s", want)
		}
	}
	if strings.Contains(log, "callid:abc123:") || strings.Contains(log, "callid:"+strings.Repeat("a", 33)) {
		t.Error("a malformed identifier reached the LoST server")
	}
}
