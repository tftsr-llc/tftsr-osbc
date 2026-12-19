// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"strings"
	"testing"
)

func newService(f *fake, emergencyAlarm *[]string) *Service {
	return &Service{
		Group: Group{Servers: []string{"a", "b"}, Mode: ModeActiveStandby, Dialer: f, Alarm: func(m string) { *emergencyAlarm = append(*emergencyAlarm, m) }},
		Max:   2,
	}
}

func req() Request {
	return Request{CallID: "call-1", FromTag: "ft", ToTag: "tt", Caller: "sip:+15551230001@carrier.example", Callee: "sip:911@psap.example"}
}

func TestStartRecordsTheCallOnceAndStopEndsIt(t *testing.T) {
	f := &fake{}
	var alarms []string
	s := newService(f, &alarms)
	if _, err := s.Start(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	// A second request for the same call is not a second recording.
	if _, err := s.Start(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("the call was dialled %d times", len(f.calls))
	}
	if got := s.Active(); len(got) != 1 || got[0].CallID != "call-1" || got[0].Servers[0] != "a" {
		t.Fatalf("active: %+v", got)
	}
	if err := s.Stop(context.Background(), "call-1"); err != nil {
		t.Fatal(err)
	}
	if len(f.ended) != 1 || len(s.Active()) != 0 {
		t.Fatalf("ended %v, active %v", f.ended, s.Active())
	}
	if err := s.Stop(context.Background(), "call-1"); err == nil {
		t.Fatal("stopping a call that is not recorded is an error")
	}
}

func TestTheLimitOnRecordingsHolds(t *testing.T) {
	f := &fake{}
	var alarms []string
	s := newService(f, &alarms)
	for _, id := range []string{"c1", "c2"} {
		r := req()
		r.CallID = id
		if _, err := s.Start(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	r := req()
	r.CallID = "c3"
	if _, err := s.Start(context.Background(), r); err == nil {
		t.Fatal("a third recording past the limit of two")
	}
	// An emergency call is recorded regardless of the limit, being counted.
	r.Emergency = true
	if _, err := s.Start(context.Background(), r); err != nil {
		t.Fatalf("an emergency call is not held to the limit: %v", err)
	}
}

func TestAnEmergencyCallWithNoRecordingServerIsStillReportedAsRunning(t *testing.T) {
	f := &fake{failed: map[string]bool{"a": true, "b": true}}
	var alarms []string
	s := newService(f, &alarms)
	r := req()
	r.Emergency = true
	st, err := s.Start(context.Background(), r)
	if err != nil {
		t.Fatalf("fail open: %v", err)
	}
	if st.Recording {
		t.Fatal("no server answered: the call is not recorded")
	}
	if len(alarms) != 1 {
		t.Fatalf("alarms: %v", alarms)
	}
	r.CallID = "call-2"
	r.Emergency = false
	if _, err := s.Start(context.Background(), r); err == nil {
		t.Fatal("a call that is not an emergency call needs a recording")
	}
}

func TestARequestIsCheckedBeforeAnythingIsDialled(t *testing.T) {
	f := &fake{}
	var alarms []string
	s := newService(f, &alarms)
	for name, mut := range map[string]func(*Request){
		"no call id":     func(r *Request) { r.CallID = "" },
		"no from tag":    func(r *Request) { r.FromTag = "" },
		"no to tag":      func(r *Request) { r.ToTag = "" },
		"no caller":      func(r *Request) { r.Caller = "" },
		"a long id":      func(r *Request) { r.CallID = strings.Repeat("a", 1100) },
		"a control char": func(r *Request) { r.CallID = "a\x00b" },
	} {
		r := req()
		mut(&r)
		if _, err := s.Start(context.Background(), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("dialled %v", f.calls)
	}
}

func TestACallThatEndsReleasesItsRecording(t *testing.T) {
	f := &fake{}
	var alarms []string
	s := newService(f, &alarms)
	_, _ = s.Start(context.Background(), req())
	s.CallEnded("call-1")
	if len(f.ended) != 1 || len(s.Active()) != 0 {
		t.Fatalf("ended %v active %v", f.ended, s.Active())
	}
	s.CallEnded("call-1") // harmless
}

func TestTheCountersSayWhatHappened(t *testing.T) {
	f := &fake{failed: map[string]bool{}}
	var alarms []string
	s := newService(f, &alarms)
	_, _ = s.Start(context.Background(), req()) // recorded
	f.failed["a"], f.failed["b"] = true, true
	r := req()
	r.CallID = "call-2"
	_, _ = s.Start(context.Background(), r) // refused: not an emergency call
	r.CallID, r.Emergency = "call-3", true
	_, _ = s.Start(context.Background(), r) // an emergency call goes on, unrecorded
	_ = s.Stop(context.Background(), "call-1")
	got := s.Stats()
	want := Stats{Started: 1, Refused: 1, Unrecorded: 1, Ended: 1, Active: 1}
	if got != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
}
