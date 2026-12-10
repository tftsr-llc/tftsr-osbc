// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
)

// The NENA preservation guarantee (docs/EMERGENCY.md): the i3 headers and the parts of a multipart body cross the SBC as they were sent, in both
// directions, in the first INVITE, in a re-INVITE, in an INFO, in the replies and in the BYE; only the SDP part is rewritten. The probe (test/siprobe/nena.go)
// compares each header line as a whole (name case, spacing, folding, the order of the lines) and the body byte for byte outside the SDP part.
var nenaCallWant = []string{
	"invite_headers=none", "invite_body=true", "invite_anchored=true", "invite_ct=true", "invite_cl=true",
	"180_headers=none",
	"200_headers=none", "200_body=true", "200_anchored=true", "200_ct=true",
	"reinvite_headers=none", "reinvite_body=true", "reinvite_200_headers=none", "reinvite_200_body=true",
	"info_headers=none", "info_body=true", "info_ct=true", "info_200_headers=none",
	"trunk_info_headers=none", "trunk_info_body=true",
	"trunk_bye_headers=none",
}

func nenaMissing(got string, want []string) []string {
	var miss []string
	for _, w := range want {
		found := false
		for _, f := range strings.Fields(got) {
			if f == w {
				found = true
			}
		}
		if !found {
			miss = append(miss, w)
		}
	}
	return miss
}

func TestNENAHeadersAndBodyPartsCrossTheSBCUnchanged(t *testing.T) {
	for _, scenario := range []string{"nena-plain", "nena-marked"} {
		s := startSBCConfig(t, emergencyCfg(100, 100, ""), nil)
		got := s.probe(scenario)
		if miss := nenaMissing(got, nenaCallWant); len(miss) > 0 {
			t.Errorf("%s: %v did not hold, got %q", scenario, miss, got)
		}
	}
}

// Mutations: each check above does see what it is aimed at. A header dropped from a request, from a reply and from a refusal, a header rewritten,
// a multipart body with a part changed: the probe reports each.
func TestProbeDetectsNENAHeadersBeingLostOrAltered(t *testing.T) {
	cases := []struct {
		name, scenario, anchor, with, want string
	}{
		{"a request header removed", "nena-plain", "route[RELAY] {", "route[RELAY] {\n\tremove_hf(\"Call-Info\");", "invite_headers=Call-Info"},
		{"a request header rewritten", "nena-plain", "route[RELAY] {", "route[RELAY] {\n\tremove_hf(\"Geolocation-Routing\");\n\tappend_hf(\"Geolocation-Routing: no\\r\\n\");", "invite_headers=Geolocation-Routing"},
		{"a reply header removed", "nena-plain", "onreply_route[MEDIA_REPLY] {", "onreply_route[MEDIA_REPLY] {\n\tremove_hf(\"Geolocation\");", "180_headers=Geolocation"},
		{"a refusal's header removed", "nena-final-424", "onreply_route[MEDIA_REPLY] {", "onreply_route[MEDIA_REPLY] {\n\tremove_hf(\"Geolocation-Error\");", "final_headers=Geolocation-Error"},
	}
	for _, c := range cases {
		s := startSBC(t, func(f Files) { weaken(t, f, c.anchor, c.with) })
		if got := s.probe(c.scenario); !strings.Contains(got, c.want) {
			t.Errorf("%s: the probe did not see it, got %q", c.name, got)
		}
	}
}

// Mutation: a body part changed on its way (here the PIDF-LO's content) is reported, and so is a Content-Type that was rewritten.
func TestProbeDetectsNENABodyPartsBeingAltered(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "route[RELAY] {", "route[RELAY] {\n\tif ($(rb{s.len}) > 0 && $rm == \"INVITE\" && !has_totag()) { set_body(\"$(rb{re.subst,/pidf\\+xml/pidf+xmlx/g})\", \"$cT\"); msg_apply_changes(); }")
	})
	if got := s.probe("nena-plain"); !strings.Contains(got, "invite_body=false") {
		t.Errorf("the probe did not see a changed body part, got %q", got)
	}
}

// The multipart shapes the MIME rules allow (the SDP last or first, a quoted boundary with a space, a preamble, an epilogue, a blank line after the
// closing delimiter) all cross with only the SDP part rewritten, in the request and in the answer.
func TestNENAMultipartShapesCrossWithOnlyTheSDPRewritten(t *testing.T) {
	s := startSBC(t, nil)
	for _, sh := range []string{"first", "last", "quoted", "pre", "epi", "pre+epi", "last+quoted", "last+pre", "last+epi", "last+quoted+pre+epi", "blank", "last+blank", "big", "last+big+epi"} {
		got := s.probe("nena-shape:" + sh)
		if want := "invite_headers=none invite_body=true invite_anchored=true invite_ct=true 200_body=true 200_anchored=true 200_ct=true"; got != want {
			t.Errorf("%s: %q", sh, got)
		}
	}
}

// The epilogue is not a way round the address checks: an SDP connection line after the closing delimiter is refused, and nothing reaches the trunk.
func TestNENAAnEpilogueNamingAnAddressIsRefused(t *testing.T) {
	s := startSBC(t, nil)
	for _, sh := range []string{"leak", "last+leak"} {
		if got := s.probe("nena-shape:" + sh); !strings.HasPrefix(got, "invite=refused") || !strings.Contains(got, "488") {
			t.Errorf("%s: %q", sh, got)
		}
	}
}

// A trunk's 200 sent a second time (the first was lost) reaches the caller with the same body, parts and all, when the body is small. The SBC keeps a copy of the
// rewritten answer for this, up to 8 KB per call (shared memory): over that, the second copy carries a media-less SDP and none of the parts. That is a stated
// limit (docs/EMERGENCY.md): the test pins it, so that a change of the limit has to change the document with it.
func TestNENAARetransmittedAnswerKeepsItsPartsUpToTheStoredSize(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("nena-shape:retx"); !strings.Contains(got, "retx_same_body=true retx_has_pidf=true") {
		t.Errorf("a small answer's retransmission lost its parts: %q", got)
	}
	if got := s.probe("nena-shape:big+retx"); !strings.Contains(got, "retx_same_body=false retx_has_pidf=false") {
		t.Errorf("the stored size of an answer for its retransmission changed: update the limit in docs/EMERGENCY.md and this test: %q", got)
	}
}

// Mutation: without the step that hands the relay the SDP alone when text follows the closing delimiter, the relay's own reader fails and the call is
// refused (503), as it was before the epilogue was read.
func TestProbeDetectsAnEpilogueNotBeingHandledAround(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weakenJS(t, f, "l.found.depth === 1 && !l.found.epi", "l.found.depth === 1")
	})
	if got := s.probe("nena-shape:epi"); !strings.Contains(got, "invite=refused") {
		t.Errorf("the probe did not see the epilogue refused, got %q", got)
	}
}

// A refusal that carries Geolocation-Error and the other i3 headers reaches the caller as the trunk sent it (the failure route does not touch it).
func TestNENAFinalAnswersKeepGeolocationErrorAndCallInfo(t *testing.T) {
	s := startSBC(t, nil)
	for _, code := range []string{"424", "486", "480", "603"} {
		if got := s.probe("nena-final-" + code); got != "final_headers=none" {
			t.Errorf("%s: %q", code, got)
		}
	}
}

// A multipart/mixed with no epilogue is read by the relay itself, so only the SDP part is rewritten: an ICE candidate that names its host (a host name or an
// mDNS name), in a text/plain part beside the SDP, would cross as it was sent. It is refused (488), with the SDP first or last, and nothing reaches the trunk.
func TestNENAACandidateInASiblingPartIsRefusedWithNoEpilogue(t *testing.T) {
	s := startSBC(t, nil)
	for _, sh := range []string{"cand", "last+cand", "mdns", "last+mdns", "cand+quoted+pre", "foldb64", "last+foldb64", "gzip", "xcte", "foldcolon", "paren", "dupcte", "foldcolon+many", "paren+many"} {
		if got := s.probe("nena-shape:" + sh); !strings.HasPrefix(got, "invite=refused") || !strings.Contains(got, "488") {
			t.Errorf("%s: %q", sh, got)
		}
	}
}

// The check above does not touch a legitimate call: the PIDF-LO and EmergencyCallData parts beside the SDP, with no address line, cross byte for byte
// (TestNENAMultipartShapesCrossWithOnlyTheSDPRewritten covers the shapes; this one names the case of the same no-epilogue body).
func TestNENALegitimateSiblingPartsStillCrossWithNoEpilogue(t *testing.T) {
	s := startSBC(t, nil)
	for _, sh := range []string{"first", "last", "note", "last+note"} {
		if got, want := s.probe("nena-shape:"+sh), "invite_headers=none invite_body=true invite_anchored=true invite_ct=true 200_body=true 200_anchored=true 200_ct=true"; got != want {
			t.Errorf("%s: %q", sh, got)
		}
	}
}

// Mutations: each of the two checks refuses the candidate on its own (the screen before the relay, and the check of the body that is sent); with both
// taken out the candidate crosses, and the probe sees the trunk receive it.
func TestProbeDetectsASiblingCandidateNotBeingScreened(t *testing.T) {
	edge := func(f Files) {
		weakenJS(t, f, "if (d !== null && (edgeSiblingBad(d.pre) || edgeSiblingBad(d.post)))", "if (false)")
	}
	post := func(f Files) {
		weakenJS(t, f, `if (mode === "post" && hasCandidate(body))`, "if (false)")
	}
	for name, weaken := range map[string]func(Files){
		"the screen before the relay out": edge,
		"the check of the sent body out":  post,
	} {
		s := startSBC(t, weaken)
		if got := s.probe("nena-shape:cand"); !strings.HasPrefix(got, "invite=refused") {
			t.Errorf("%s: the candidate crossed although the other check is in place: %q", name, got)
		}
	}
	s := startSBC(t, func(f Files) { edge(f); post(f) })
	if got := s.probe("nena-shape:cand"); strings.HasPrefix(got, "invite=refused") {
		t.Errorf("both checks out: the candidate was still refused, so the probe does not see the leak: %q", got)
	}
}
