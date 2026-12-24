// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// SwitchRefused is the answer of the HA service that it will not hand the role over, with its reason (a standby that is not ready, a node that is not active).
type SwitchRefused struct{ Reason string }

func (e *SwitchRefused) Error() string { return "the switchover was refused: " + e.Reason }

// SwitchoverResponse says the request was taken: the hand-over follows within a few heartbeats, and the status of the pair shows it.
type SwitchoverResponse struct {
	State string `json:"state"`
}

// SwitchoverRequest may be left out. Confirm is the phrase that a refusal named, typed by the one who asks, when calls that are up lose their audio by it.
type SwitchoverRequest struct {
	Confirm string `json:"confirm,omitempty"`
}

// TakeoverRequest is the statement that the other node is powered off. Confirm is typed by the one who makes it.
type TakeoverRequest struct {
	Confirm string `json:"confirm"`
}

// switchPhrase is the form of ha.SwitchoverPhrase: nothing else goes into the audit log or to the HA service.
var switchPhrase = regexp.MustCompile(`^(CALLS MAY LOSE THEIR AUDIO|1 CALL LOSES ITS AUDIO|[0-9]{1,6} CALLS LOSE THEIR AUDIO)$`)

func (s *Server) haRoutes() []Route {
	return []Route{
		{Method: http.MethodPost, Path: "/v1/ha/switchover", OperationID: "ha.switchover",
			Summary: "Make the pair switch over: on the active node it hands the role to the standby, on the standby it asks the active node to hand the role to this one (see docs/MAINTENANCE.md). It is refused while the standby does not have the media of every call that is up; the refusal names the phrase that confirm must have to go on all the same",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: SwitchoverRequest{}, NoBody: true, Response: SwitchoverResponse{}, Audited: true, Handler: s.haSwitchover},
		// it brings a site back into service: an audit log that cannot be written does not hold it up
		{Method: http.MethodPost, Path: "/v1/ha/takeover", OperationID: "ha.takeover",
			Summary: "On a standby that waits because the other node is silent: say that the other node is powered off, and become the active node. If that is not true, two nodes are active. confirm must be \"" + ha.TakeoverPhrase + "\"",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: TakeoverRequest{}, Response: SwitchoverResponse{}, Audited: true, RestoresService: true, Handler: s.haTakeover},
	}
}

func (s *Server) haSwitchover(c *Call) (any, error) {
	if s.deps.Switchover == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host is not a node of a pair")
	}
	c.Target("ha")
	standby := false
	if s.deps.Role != nil {
		if role, _, err := s.deps.Role(); err == nil && role != "" {
			c.Note("node_role", role)
			if role == "standby" {
				standby = true
				c.Note("forwarded", "to the active node") // the standby's HA service asks the active node over the link of the pair
			}
		}
	}
	ctx, cancel := context.WithTimeout(c.R.Context(), 20*time.Second)
	defer cancel()
	ask := s.deps.Switchover
	if phrase := c.Body.(*SwitchoverRequest).Confirm; phrase != "" {
		if s.deps.SwitchoverConfirmed == nil || !switchPhrase.MatchString(phrase) {
			return nil, errf(http.StatusUnprocessableEntity, "invalid", "confirm is the phrase that the refusal of the switchover named, or is left out")
		}
		c.Note("confirmed", phrase)
		ask = func(ctx context.Context) error { return s.deps.SwitchoverConfirmed(ctx, phrase) }
	}
	err := ask(ctx)
	var refused *SwitchRefused
	switch {
	case err == nil:
		return SwitchoverResponse{State: "asked"}, nil
	case errors.As(err, &refused):
		return nil, errf(http.StatusConflict, "refused", "%s", refused.Reason)
	}
	s.deps.Logf("api: switchover: %v", err) // what the host said stays in the log
	if standby {
		return nil, errf(http.StatusServiceUnavailable, "unavailable", "the active node did not answer the request. If it is dead, power it off, make sure that it is, and take over by hand on this node (Maintenance, Take over by hand; POST /v1/ha/takeover; or ha takeover in the console of this node)")
	}
	return nil, errf(http.StatusServiceUnavailable, "unavailable", "the HA service did not take the request")
}

// haTakeover hands the statement of the administrator to the HA service of this node, which checks everything else: it refuses while the other node shows life.
func (s *Server) haTakeover(c *Call) (any, error) {
	if s.deps.Takeover == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host is not a node of a pair")
	}
	c.Target("ha")
	if s.deps.Role != nil {
		if role, _, err := s.deps.Role(); err == nil && role != "" {
			c.Note("node_role", role)
		}
	}
	if c.Body.(*TakeoverRequest).Confirm != ha.TakeoverPhrase {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "two nodes are active at once if the other node still runs: power it off first, then confirm must be %q", ha.TakeoverPhrase)
	}
	c.Note("statement", "said that the other node is powered off")
	ctx, cancel := context.WithTimeout(c.R.Context(), 20*time.Second)
	defer cancel()
	err := s.deps.Takeover(ctx)
	var refused *SwitchRefused
	switch {
	case err == nil:
		return SwitchoverResponse{State: "asked"}, nil
	case errors.As(err, &refused):
		return nil, errf(http.StatusConflict, "refused", "%s", refused.Reason)
	}
	s.deps.Logf("api: takeover: %v", err)
	return nil, errf(http.StatusServiceUnavailable, "unavailable", "the HA service did not take the request: try again, or run ha takeover in the console of this node (on a host without the console: osbc-ha takeover as root)")
}
