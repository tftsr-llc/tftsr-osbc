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
	for _, want := range []string{"codec-strip-all", "codec-except-pcmu", "codec-except-opus", "codec-except-telephone-event", "codec-except-t140", "codec-except-h264", "codec-except-cn"} {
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
		`$var(cflags) = "codec-strip-all codec-except-av1`,
		`$var(msflags) = "transport-protocol=RTP/AVP codec-strip-all codec-except-av1`, // the caller's requests to the trunk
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
	f := mediaFlags(config.Trunk{MediaSecurity: "required", AllowedCodecs: []string{"PCMU"}}, false)
	if !strings.HasPrefix(f, "transport-protocol=RTP/SAVP DTLS=off SDES-only-AES_CM_128_HMAC_SHA1_80 codec-strip-all ") {
		t.Errorf("flags: %q", f)
	}
}

// A call with no allowed audio codec is refused by the script before the relay is asked, and the list it checks is the audio codecs of the trunk's list alone.
func TestTheScriptRefusesACallWithNoAllowedAudioCodec(t *testing.T) {
	r := mustRender(t, codecConfig("PCMU", "PCMA", "telephone-event"))
	all := r["routes.cfg"] + r["kamailio.cfg"]
	for _, want := range []string{
		`$var(codecs) = ",pcmu,pcma,";`, // the always kept encodings do not make an audio stream usable
		`$dlg_var(codecs) = $var(codecs);`,
		`jsdt_run("osbc_codecs");`,
		`no audio codec of it is allowed on the trunk`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not rendered", want)
		}
	}
	if !strings.Contains(strings.Join(mapValues(r), "\n"), "function codecsOK(body, allowed, every)") {
		t.Error("the script has no codec check")
	}
	if r := mustRender(t, codecConfig()); strings.Contains(r["routes.cfg"], "$var(codecs) = \",") {
		t.Error("a trunk with no list gets a check")
	}
}

func mapValues(m Files) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// The flags and the script's list are written in one form, so that two trunks that name the same codecs differently still have the same media settings (the
// overflow of a LoST call to the default trunk compares them).
func TestCodecFlagsDoNotDependOnCaseOrOrder(t *testing.T) {
	a := codecFlags(config.Trunk{AllowedCodecs: []string{"PCMU", "PCMA"}})
	b := codecFlags(config.Trunk{AllowedCodecs: []string{"pcma", "pcmu"}})
	if a != b {
		t.Errorf("%q != %q", a, b)
	}
}

// What a trunk answers, and what a caller answers the trunk's re-INVITE, is checked too: the script's check is rendered into the reply route.
func TestTheScriptChecksTheSDPOfAReplyToo(t *testing.T) {
	r := mustRender(t, codecConfig("PCMU"))
	all := r["routes.cfg"] + r["kamailio.cfg"]
	for _, want := range []string{`$var(cmode) = 1;`, `answer from $si refused: an audio codec of it is not allowed on the trunk`} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not rendered", want)
		}
	}
}

// The script keeps its own copy of the always-kept names: it must be the config's list.
func TestTheScriptKnowsTheSameAlwaysKeptCodecsAsTheConfig(t *testing.T) {
	var want []string
	for _, n := range config.CodecsAlwaysKept {
		want = append(want, strings.ToLower(n))
	}
	if !strings.Contains(egressJS(base()), `var KEPT_CODECS = ",`+strings.Join(want, ",")+`,";`) {
		t.Errorf("KEPT_CODECS of the script is not %v", want)
	}
}
