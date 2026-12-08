// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import "testing"

// A tag is chosen by the other side and goes into commands to the media relay, which are split at spaces: a tag with one, which a quoted
// tag may have, must not be able to name another call.
func TestATagCannotNameTheMediaOfAnotherCall(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("tag-with-parameters")
	mustContain(t, got, "victim=true", `other="SIP/2.0 400`)
}

// The far side's tag cannot be refused with an answer: it is kept out of the commands.
func TestATrunkTagCannotNameTheMediaOfAnotherCall(t *testing.T) {
	s := startSBC(t, nil)
	mustContain(t, s.probe("trunk-tag-with-parameters"), "victim=true")
}

// A reply carries a Call-ID and tags of its own, chosen by whoever answers: one that names another call than the request reaches nothing.
func TestAReplyCannotNameTheMediaOfAnotherCall(t *testing.T) {
	for scenario, want := range map[string]string{
		"reply-names-another-call":  "victim=true",
		"answer-names-another-call": "known=true redirected=false",
	} {
		t.Run(scenario, func(t *testing.T) {
			s := startSBC(t, nil)
			mustContain(t, s.probe(scenario), want)
		})
	}
}

// The relay knows a call by its Call-ID alone: a second call under the Call-ID of one that is up would act on that one's media, with a
// From-tag that is the far side's there. There is one call for a Call-ID.
func TestASecondCallCannotShareTheCallIDOfALiveOne(t *testing.T) {
	s := startSBC(t, nil)
	mustContain(t, s.probe("shared-call-id"), `refused "SIP/2.0 482`, "redirected=false", "victim=true")
}
