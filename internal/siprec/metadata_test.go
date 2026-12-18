// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func sample() Session {
	return Session{
		ID:       "0f8fad5b-d9cb-469f-a165-70867728950e",
		CallID:   "abc123@sbc",
		Start:    time.Date(2026, 12, 17, 9, 30, 0, 0, time.FixedZone("EST", -5*3600)),
		NENACall: "urn:emergency:uid:callid:abc:psap.example",
		Incident: "urn:emergency:uid:incidentid:xyz:psap.example",
		Participants: []Participant{
			{ID: "p-caller", AOR: "sip:+15551230001@carrier.example", Name: "Caller"},
			{ID: "p-psap", AOR: "sip:911@psap.example"},
		},
		Streams: []Stream{
			{ID: "s-caller", Label: "1", Sender: "p-caller"},
			{ID: "s-psap", Label: "2", Sender: "p-psap"},
		},
	}
}

type doc struct {
	XMLName xml.Name `xml:"recording"`
	NS      string   `xml:"xmlns,attr"`
	Dm      string   `xml:"datamode"`
	Group   []struct {
		ID string `xml:"group_id,attr"`
	} `xml:"group"`
	Sessions []struct {
		ID    string `xml:"session_id,attr"`
		Start string `xml:"start-time"`
		Ext   string `xml:",innerxml"`
	} `xml:"session"`
	Participants []struct {
		ID   string   `xml:"participant_id,attr"`
		AOR  []string `xml:"nameID>aor"`
		Name string   `xml:"nameID>name"`
	} `xml:"participant"`
	Streams []struct {
		ID    string `xml:"stream_id,attr"`
		Sess  string `xml:"session_id,attr"`
		Label string `xml:"label"`
		Start string `xml:"start-time"`
	} `xml:"stream"`
	Assoc []struct {
		Sess  string `xml:"session_id,attr"`
		Start string `xml:"associate-time"`
	} `xml:"participantsessionassoc"`
	SAssoc []struct {
		Part string `xml:"participant_id,attr"`
		Strm string `xml:"stream_id,attr"`
	} `xml:"participantstreamassoc"`
}

func parse(t *testing.T, b []byte) doc {
	t.Helper()
	var d doc
	if err := xml.Unmarshal(b, &d); err != nil {
		t.Fatalf("not xml: %v\n%s", err, b)
	}
	return d
}

func TestMetadataIsRFC7865Complete(t *testing.T) {
	b, err := BuildMetadata(sample())
	if err != nil {
		t.Fatal(err)
	}
	d := parse(t, b)
	if d.NS != "urn:ietf:params:xml:ns:recording:1" || d.Dm != "complete" {
		t.Fatalf("namespace or datamode wrong: %q %q", d.NS, d.Dm)
	}
	if len(d.Sessions) != 1 || d.Sessions[0].ID != sample().ID {
		t.Fatalf("session: %+v", d.Sessions)
	}
	if len(d.Participants) != 2 || len(d.Streams) != 2 {
		t.Fatalf("participants %d streams %d", len(d.Participants), len(d.Streams))
	}
	if len(d.SAssoc) != 2 {
		t.Fatalf("every stream needs a sender association: %+v", d.SAssoc)
	}
	if len(d.Assoc) != 2 {
		t.Fatalf("every participant needs a session association: %+v", d.Assoc)
	}
	for _, s := range d.Streams {
		if s.Sess != sample().ID {
			t.Fatalf("stream %s not tied to session", s.ID)
		}
	}
}

func TestMetadataTimesAreUTC(t *testing.T) {
	b, err := BuildMetadata(sample())
	if err != nil {
		t.Fatal(err)
	}
	d := parse(t, b)
	// 09:30 at -05:00 is 14:30 UTC.
	if got := d.Sessions[0].Start; got != "2026-12-17T14:30:00Z" {
		t.Fatalf("start time %q", got)
	}
	for _, a := range d.Assoc {
		if !strings.HasSuffix(a.Start, "Z") {
			t.Fatalf("association time not UTC: %q", a.Start)
		}
	}
}

func TestMetadataCarriesTheNENAIdentifiers(t *testing.T) {
	b, _ := BuildMetadata(sample())
	d := parse(t, b)
	ext := d.Sessions[0].Ext
	for _, want := range []string{"urn:emergency:uid:callid:abc:psap.example", "urn:emergency:uid:incidentid:xyz:psap.example"} {
		if !strings.Contains(ext, want) {
			t.Fatalf("session extension lacks %q: %s", want, ext)
		}
	}
	// A call that has no NENA identifiers carries no extension.
	s := sample()
	s.NENACall, s.Incident = "", ""
	b, _ = BuildMetadata(s)
	if strings.Contains(string(b), "extensiondata") {
		t.Fatalf("empty extension written:\n%s", b)
	}
}

func TestMetadataEscapesWhatTheCallerControls(t *testing.T) {
	s := sample()
	s.Participants[0].Name = `</name><injected/>"&`
	s.Participants[0].AOR = "sip:a@b?x=<y>&z"
	b, err := BuildMetadata(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "<injected/>") {
		t.Fatalf("name broke out of its element:\n%s", b)
	}
	parse(t, b) // still well-formed
}

func TestMetadataRefusesWhatItCannotDescribe(t *testing.T) {
	cases := map[string]func(*Session){
		"no id":              func(s *Session) { s.ID = "" },
		"no participants":    func(s *Session) { s.Participants = nil },
		"no streams":         func(s *Session) { s.Streams = nil },
		"unknown sender":     func(s *Session) { s.Streams[0].Sender = "nobody" },
		"duplicate part id":  func(s *Session) { s.Participants[1].ID = s.Participants[0].ID },
		"duplicate stream":   func(s *Session) { s.Streams[1].ID = s.Streams[0].ID },
		"zero start":         func(s *Session) { s.Start = time.Time{} },
		"control char in id": func(s *Session) { s.Participants[0].ID = "p\x00" },
	}
	for name, mut := range cases {
		s := sample()
		mut(&s)
		if _, err := BuildMetadata(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
