// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func codecConfig(allowed ...string) config.Config {
	c := base()
	c.Trunks[0].AllowedCodecs = allowed
	return c
}

// A trunk with a list takes every codec out but its own and the ones that ride beside audio; one without a list takes none out.
func TestAllowedCodecsBecomeRelayFlags(t *testing.T) {
	f := codecFlags(config.Trunk{AllowedCodecs: []string{"PCMU", "opus"}})
	for _, want := range []string{"codec-strip-all", "codec-except-PCMU", "codec-except-opus", "codec-except-telephone-event", "codec-except-t140", "codec-except-H264", "codec-except-CN"} {
		if !strings.Contains(f, want) {
			t.Errorf("%q is not in %q", want, f)
		}
	}
	if strings.Count(f, "codec-except-telephone-event") != 1 {
		t.Errorf("an always kept codec is named twice: %q", f)
	}
	if got := codecFlags(config.Trunk{}); got != "" {
		t.Errorf("a trunk with no list has flags: %q", got)
	}
	if f := codecFlags(config.Trunk{AllowedCodecs: []string{"telephone-event", "PCMU"}}); strings.Count(strings.ToLower(f), "codec-except-telephone-event") != 1 {
		t.Errorf("a codec that is both listed and always kept is named twice: %q", f)
	}
}

func TestTheCodecFlagsReachTheRelayInBothDirectionsOfTheTrunkLeg(t *testing.T) {
	r := mustRender(t, codecConfig("PCMU", "PCMA"))
	all := r["routes.cfg"] + r["kamailio.cfg"]
	for _, want := range []string{
		`$var(cflags) = "codec-strip-all codec-except-PCMU codec-except-PCMA`,
		`$var(msflags) = "codec-strip-all codec-except-PCMU`, // the caller's requests to the trunk
		`$dlg_var(cflags) = $var(cflags);`,
		`$var(ms) = $dlg_var(cflags);`,                  // the trunk's own requests
		`$var(rf) = $var(rf) + " " + $dlg_var(cflags);`, // the replies
	} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not rendered", want)
		}
	}
	if r := mustRender(t, codecConfig()); strings.Contains(r["routes.cfg"], "codec-strip") {
		t.Error("a trunk with no list gets codec flags")
	}
}

// With SRTP and a list the flags are one string, SRTP first.
func TestTheCodecFlagsFollowTheMediaSecurityFlags(t *testing.T) {
	f := mediaFlags(config.Trunk{MediaSecurity: "required", AllowedCodecs: []string{"PCMU"}})
	if !strings.HasPrefix(f, "transport-protocol=RTP/SAVP DTLS=off SDES-only-AES_CM_128_HMAC_SHA1_80 codec-strip-all ") {
		t.Errorf("flags: %q", f)
	}
}
