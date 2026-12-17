// SPDX-License-Identifier: AGPL-3.0-only

// Package siprec is the recording client of the SBC (RFC 7866, with the metadata of RFC 7865). This file writes the recording metadata.
package siprec

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"time"
)

// MetadataNS is the namespace of the recording metadata (RFC 7865).
const MetadataNS = "urn:ietf:params:xml:ns:recording:1"

// NENANS is the namespace of the NENA identifiers in the extension data of a session (ours: the RFC leaves the extension open).
const NENANS = "urn:tftsr:osbc:siprec:nena:1"

// Session is one recorded call.
type Session struct {
	// ID is the recording session id, a UUID.
	ID string
	// CallID is the Call-ID of the call being recorded.
	CallID string
	// FromTag and ToTag are the tags of the two sides of the call: the media relay is asked for the media of both.
	FromTag, ToTag string
	// Start is when the call began; it is written in UTC.
	Start time.Time
	// NENACall and Incident are the NENA call and incident identifiers, when the call has them.
	NENACall, Incident string
	Participants       []Participant
	Streams            []Stream
}

// Participant is a party of the call.
type Participant struct {
	ID   string
	AOR  string
	Name string
}

// Stream is one direction of the media: it is sent by one participant. Label ties it to the a=label line of the SDP.
type Stream struct {
	ID     string
	Label  string
	Sender string
}

func utc(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func badID(s string) bool {
	if s == "" {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// BuildMetadata writes the complete metadata document of a session: its session, participants, streams, and the associations between them.
func BuildMetadata(s Session) ([]byte, error) {
	if badID(s.ID) {
		return nil, errors.New("siprec: the session has no usable id")
	}
	if s.Start.IsZero() {
		return nil, errors.New("siprec: the session has no start time")
	}
	if len(s.Participants) == 0 || len(s.Streams) == 0 {
		return nil, errors.New("siprec: a session needs participants and streams")
	}
	parts := map[string]bool{}
	for _, p := range s.Participants {
		if badID(p.ID) || parts[p.ID] {
			return nil, fmt.Errorf("siprec: participant id %q is empty, unusable or repeated", p.ID)
		}
		parts[p.ID] = true
	}
	streams := map[string]bool{}
	for _, st := range s.Streams {
		if badID(st.ID) || streams[st.ID] {
			return nil, fmt.Errorf("siprec: stream id %q is empty, unusable or repeated", st.ID)
		}
		if !parts[st.Sender] {
			return nil, fmt.Errorf("siprec: stream %q is sent by an unknown participant", st.ID)
		}
		streams[st.ID] = true
	}
	var b bytes.Buffer
	esc := func(v string) string {
		var e bytes.Buffer
		_ = xml.EscapeText(&e, []byte(v))
		return e.String()
	}
	start := utc(s.Start)
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<recording xmlns="%s">`+"\n", MetadataNS)
	b.WriteString("  <datamode>complete</datamode>\n")
	fmt.Fprintf(&b, `  <session session_id="%s">`+"\n", esc(s.ID))
	fmt.Fprintf(&b, "    <start-time>%s</start-time>\n", start)
	if s.NENACall != "" || s.Incident != "" {
		fmt.Fprintf(&b, `    <extensiondata xmlns:nena="%s">`+"\n", NENANS)
		if s.NENACall != "" {
			fmt.Fprintf(&b, "      <nena:callid>%s</nena:callid>\n", esc(s.NENACall))
		}
		if s.Incident != "" {
			fmt.Fprintf(&b, "      <nena:incidentid>%s</nena:incidentid>\n", esc(s.Incident))
		}
		b.WriteString("    </extensiondata>\n")
	}
	b.WriteString("  </session>\n")
	for _, p := range s.Participants {
		fmt.Fprintf(&b, `  <participant participant_id="%s">`+"\n", esc(p.ID))
		b.WriteString("    <nameID")
		fmt.Fprintf(&b, ` aor="%s"`, esc(p.AOR))
		if p.Name != "" {
			fmt.Fprintf(&b, ">\n      <name>%s</name>\n    </nameID>\n", esc(p.Name))
		} else {
			b.WriteString("/>\n")
		}
		b.WriteString("  </participant>\n")
	}
	for _, st := range s.Streams {
		fmt.Fprintf(&b, `  <stream stream_id="%s" session_id="%s">`+"\n", esc(st.ID), esc(s.ID))
		fmt.Fprintf(&b, "    <label>%s</label>\n", esc(st.Label))
		b.WriteString("  </stream>\n")
	}
	for _, p := range s.Participants {
		fmt.Fprintf(&b, `  <participantsessionassoc participant_id="%s" session_id="%s">`+"\n", esc(p.ID), esc(s.ID))
		fmt.Fprintf(&b, "    <associate-time>%s</associate-time>\n", start)
		b.WriteString("  </participantsessionassoc>\n")
	}
	for _, st := range s.Streams {
		fmt.Fprintf(&b, `  <participantstreamassoc participant_id="%s">`+"\n", esc(st.Sender))
		fmt.Fprintf(&b, "    <send>%s</send>\n", esc(st.ID))
		b.WriteString("  </participantstreamassoc>\n")
	}
	b.WriteString("</recording>\n")
	return b.Bytes(), nil
}
