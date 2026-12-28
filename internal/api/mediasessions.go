// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// The sessions of the media relay that have no dialog and that the SBC does not release by itself (internal/relay, held.go; MAINTENANCE.md): every role
// sees them, and an administrator releases one, chosen by its Call-ID, with the phrase that says it cuts its audio if it is in use.

// HeldSessionInfo is one of them. AgeSeconds is how long ago the relay made it, QuietSeconds how long ago its last media packet came (absent when
// none ever did).
type HeldSessionInfo struct {
	CallID       string     `json:"call_id"`
	Emergency    bool       `json:"emergency"`
	CreatedAt    time.Time  `json:"created_at"`
	AgeSeconds   int64      `json:"age_seconds"`
	LastPacketAt *time.Time `json:"last_packet_at,omitempty"`
	QuietSeconds *int64     `json:"quiet_seconds,omitempty"`
	LastSignalAt *time.Time `json:"last_signal_at,omitempty"`
	Ports        []int      `json:"ports"`
	// Seen is what a release of it asks for: the session as it was listed.
	Seen string `json:"seen"`
}

// HeldSessionsResponse is the list, the oldest first, as of ListedAt (it is made every minute). Total counts them all, listed or not; NotJudged the
// sessions without a dialog that the relay could not be asked about.
type HeldSessionsResponse struct {
	ListedAt      time.Time         `json:"listed_at"`
	Total         int               `json:"total"`
	NotJudged     int               `json:"not_judged"`
	Sessions      []HeldSessionInfo `json:"sessions"`
	Confirmation  string            `json:"confirmation"`
	EmergencyCall string            `json:"emergency_confirmation"`
	Warning       string            `json:"warning"`
}

// ReleaseSessionRequest releases one session.
type ReleaseSessionRequest struct {
	CallID string `json:"call_id"`
	// Confirm is "CUT THE AUDIO IF IN USE", and for the session of an emergency call "CUT THE 911 AUDIO IF IN USE".
	Confirm string `json:"confirm"`
	// Seen is the seen of the session in the list. The release is refused when the session of that Call-ID is not that one any more.
	Seen string `json:"seen"`
}

// ReleaseSessionResponse names the session that was released.
type ReleaseSessionResponse struct {
	Released string `json:"released"`
	// LastPacketAt is when its last media packet had come, as the relay said just before the release (absent: none ever did).
	LastPacketAt *time.Time `json:"last_packet_at,omitempty"`
}

const releaseWarning = "A release cuts the audio of the session if it is still in use. The SBC does not know whether it is: that is why it keeps the session. " + relay.NoMarkWarning

func (s *Server) mediaSessionRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/media/sessions", OperationID: "media.sessions.list", Summary: "The sessions of the media relay without a dialog that the SBC does not release by itself, the oldest first",
			Auth: AuthPermission, Permission: auth.PermMaintenanceRead, Response: HeldSessionsResponse{}, Handler: s.mediaSessionList},
		{Method: http.MethodPost, Path: "/v1/media/sessions/release", OperationID: "media.sessions.release",
			Summary: "Release one of them, which cuts its audio if it is still in use; confirm must be \"" + relay.ConfirmRelease + "\", for an emergency call \"" + relay.ConfirmReleaseEmergency + "\"",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: ReleaseSessionRequest{}, Response: ReleaseSessionResponse{}, Audited: true, LongRunning: true, Handler: s.mediaSessionRelease},
	}
}

// heldSessions is the published list without the sessions whose call has a dialog now. Without a current listing of the dialogs there is no list.
func (s *Server) heldSessions() (relay.HeldList, map[string]bool, error) {
	if s.deps.HeldSessions == nil || s.deps.Calls == nil {
		return relay.HeldList{}, nil, errf(http.StatusNotFound, "not_available", "this host does not list the sessions of a media relay")
	}
	l, err := s.deps.HeldSessions()
	if err != nil {
		return relay.HeldList{}, nil, errf(http.StatusServiceUnavailable, "unavailable", "no current list of the sessions is published (the standby of a pair publishes none)")
	}
	d, err := s.deps.Calls()
	if err != nil {
		return relay.HeldList{}, nil, errf(http.StatusServiceUnavailable, "unavailable", "no current list of the calls is published, so it is not known which sessions belong to a call")
	}
	calls := make(map[string]bool, len(d.CallIDs))
	for _, id := range d.CallIDs {
		calls[id] = true
	}
	l.Sessions = slices.DeleteFunc(slices.Clone(l.Sessions), func(h relay.HeldSession) bool { return calls[h.CallID] })
	return l, calls, nil
}

func (s *Server) mediaSessionList(*Call) (any, error) {
	l, _, err := s.heldSessions()
	if err != nil {
		return nil, err
	}
	now := s.deps.Now()
	seconds := func(t time.Time) int64 { return int64(max(now.Sub(t), 0) / time.Second) }
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	out := HeldSessionsResponse{ListedAt: l.Time.UTC(), Total: l.Total, NotJudged: l.NotJudged, Sessions: make([]HeldSessionInfo, 0, len(l.Sessions)),
		Confirmation: relay.ConfirmRelease, EmergencyCall: relay.ConfirmReleaseEmergency, Warning: releaseWarning}
	for _, h := range l.Sessions {
		i := HeldSessionInfo{CallID: h.CallID, Emergency: h.Emergency, CreatedAt: h.Created.UTC(), AgeSeconds: seconds(h.Created), LastPacketAt: at(h.LastPacket), LastSignalAt: at(h.LastSignal), Ports: append([]int{}, h.Ports...), Seen: relay.SeenMark(h.Created)}
		if i.LastPacketAt != nil {
			q := seconds(h.LastPacket)
			i.QuietSeconds = &q
		}
		out.Sessions = append(out.Sessions, i)
	}
	return out, nil
}

func (s *Server) mediaSessionRelease(c *Call) (any, error) {
	m, err := s.asking()
	if err != nil {
		return nil, err
	}
	req := c.Body.(*ReleaseSessionRequest)
	id := req.CallID
	if !relay.ValidCallID(id) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "call_id must be a Call-ID: 1 to 1024 printable characters with no space")
	}
	c.Target(id)
	// recorded for every attempt, the refused ones too; only what has the expected form is copied into the log
	if req.Confirm == relay.ConfirmRelease || req.Confirm == relay.ConfirmReleaseEmergency {
		c.Note("confirmed", req.Confirm)
	}
	if relay.ValidSeen(req.Seen) {
		c.Note("seen", req.Seen)
	}
	if req.Confirm != relay.ConfirmRelease && req.Confirm != relay.ConfirmReleaseEmergency {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "this cuts the audio of the session if it is still in use: confirm must be %q, for the session of an emergency call %q", relay.ConfirmRelease, relay.ConfirmReleaseEmergency)
	}
	if !relay.ValidSeen(req.Seen) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "seen must be the seen of the session in the list: it says what you were shown")
	}
	l, calls, err := s.heldSessions()
	if err != nil {
		return nil, err
	}
	if calls[id] {
		return nil, errf(http.StatusConflict, "refused", "the SBC holds a call with this Call-ID: end it with calls end")
	}
	h, ok := l.Find(id)
	if !ok {
		return nil, errf(http.StatusNotFound, "not_found", "that session is not in the list of those without a dialog that stay")
	}
	switch {
	case h.Emergency && req.Confirm != relay.ConfirmReleaseEmergency:
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "%s To release it all the same, confirm must be %q", relay.EmergencyWarning, relay.ConfirmReleaseEmergency)
	case !h.Emergency && req.Confirm != relay.ConfirmRelease:
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "this session is not of an emergency call: confirm must be %q", relay.ConfirmRelease)
	}
	ports := make([]string, len(h.Ports))
	for i, p := range h.Ports {
		ports[i] = strconv.Itoa(p)
	}
	c.Note("emergency", strconv.FormatBool(h.Emergency))
	c.Note("made_at", h.Created.UTC().Format(time.RFC3339))
	if !h.LastPacket.IsZero() {
		c.Note("last_packet_at", h.LastPacket.UTC().Format(time.RFC3339))
	}
	c.Note("ports", strings.Join(ports[:min(len(ports), 16)], ","))
	var last time.Time
	if _, err := s.maintain(c, m, func() (err error) {
		last, err = m.Helper.ReleaseSession(id, req.Confirm, req.Seen)
		return err
	}); err != nil {
		return nil, err
	}
	res := ReleaseSessionResponse{Released: id}
	if last.IsZero() {
		c.Note("last_packet_at_release", "never")
	} else {
		at := last.UTC()
		res.LastPacketAt = &at
		c.Note("last_packet_at_release", at.Format(time.RFC3339))
	}
	return res, nil
}
