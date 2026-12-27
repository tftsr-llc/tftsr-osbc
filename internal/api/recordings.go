// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// Recorder is the recording client (internal/siprec.ControlClient): the management service asks it, and nothing else can start a recording.
type Recorder interface {
	Start(ctx context.Context, callID string) (siprec.Status, error)
	Stop(ctx context.Context, callID string) error
	List(ctx context.Context) ([]siprec.Status, error)
}

// RecordingStartRequest names the call to record, by its Call-ID.
type RecordingStartRequest struct {
	CallID string `json:"call_id"`
}

// RecordingsResponse is the calls that are held by the recording client.
type RecordingsResponse struct {
	Recordings []siprec.Status `json:"recordings"`
}

func (s *Server) recordingRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/recordings", OperationID: "recordings.list", Summary: "The calls that are being recorded, and the recording servers that hold them",
			Auth: AuthPermission, Permission: auth.PermRecordingsRead, Response: RecordingsResponse{}, Handler: s.recordingsList},
		{Method: http.MethodPost, Path: "/v1/recordings", OperationID: "recordings.start", Summary: "Record an answered call, by its Call-ID (SIPREC); an emergency call goes on if no recording server answers",
			Auth: AuthPermission, Permission: auth.PermRecordingsManage, Request: RecordingStartRequest{}, Response: siprec.Status{}, Audited: true, Handler: s.recordingStart},
		{Method: http.MethodDelete, Path: "/v1/recordings/{call_id}", OperationID: "recordings.stop", Summary: "End the recording of a call; the call goes on",
			Auth: AuthPermission, Permission: auth.PermRecordingsManage, Audited: true, Handler: s.recordingStop},
	}
}

func (s *Server) recorder() (Recorder, error) {
	if s.deps.Recorder == nil || s.deps.Recorder() == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this SBC has no recording client (the configuration has no siprec section)")
	}
	return s.deps.Recorder(), nil
}

// recordingError turns the recording client's refusals into answers.
func (s *Server) recordingError(err error) error {
	switch {
	case errors.Is(err, siprec.ErrNoCall):
		return errf(http.StatusNotFound, "no_call", "no answered call has that Call-ID")
	case errors.Is(err, siprec.ErrNotRecorded):
		return errf(http.StatusNotFound, "not_recorded", "that call is not being recorded")
	case errors.Is(err, siprec.ErrNoServer):
		return errf(http.StatusBadGateway, "no_server", "no recording server answered; the call is not recorded")
	case errors.Is(err, siprec.ErrLimit):
		return errf(http.StatusTooManyRequests, "limit", "the most recordings of calls that are not emergency calls stand")
	case errors.Is(err, siprec.ErrNoAudio), errors.Is(err, siprec.ErrNoSession):
		return errf(http.StatusConflict, "no_audio", "the call has no audio to record: it has carried none since this node took it over, or its media has ended")
	case errors.Is(err, siprec.ErrPorts):
		return errf(http.StatusTooManyRequests, "no_ports", "recording may take no more media ports: they are kept for calls")
	case errors.Is(err, siprec.ErrMedia):
		return errf(http.StatusBadGateway, "no_media", "the media relay gave no copy of the call's audio; the call is not recorded")
	case errors.Is(err, siprec.ErrUnavailable):
		return errf(http.StatusServiceUnavailable, "unavailable", "the recording client cannot be reached")
	}
	s.deps.Logf("api: recordings: %v", err)
	return errf(http.StatusInternalServerError, "failed", "the recording client failed")
}

func (s *Server) recordingsList(c *Call) (any, error) {
	r, err := s.recorder()
	if err != nil {
		return nil, err
	}
	l, err := r.List(c.R.Context())
	if err != nil {
		return nil, s.recordingError(err)
	}
	if l == nil {
		l = []siprec.Status{}
	}
	return RecordingsResponse{Recordings: l}, nil
}

// callIDOK is the rule of a Call-ID that is asked for: printable ASCII with no white space, at most 256 bytes.
func callIDOK(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

func (s *Server) recordingStart(c *Call) (any, error) {
	r, err := s.recorder()
	if err != nil {
		return nil, err
	}
	id := c.Body.(*RecordingStartRequest).CallID
	if !callIDOK(id) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "call_id is 1 to 256 printable characters with no space")
	}
	c.Target(s.safeTarget(id))
	st, err := r.Start(c.R.Context(), id)
	if err != nil {
		return nil, s.recordingError(err)
	}
	if st.Recording {
		c.Note("recorded", "yes")
	} else {
		c.Note("recorded", "no") // an emergency call that went on with no recording server
	}
	return st, nil
}

func (s *Server) recordingStop(c *Call) (any, error) {
	r, err := s.recorder()
	if err != nil {
		return nil, err
	}
	id := c.R.PathValue("call_id")
	if !callIDOK(id) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "the Call-ID is 1 to 256 printable characters with no space")
	}
	c.Target(s.safeTarget(id))
	if err := r.Stop(c.R.Context(), id); err != nil {
		return nil, s.recordingError(err)
	}
	return nil, nil
}
