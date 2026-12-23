// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
)

// Freezer is the freeze of the configuration during an upgrade (docs/UPGRADE.md).
type Freezer interface {
	State() freeze.State
	LiftFor(actor string) time.Time
}

const liftConfirmation = "CHANGE DURING UPGRADE"

// LiftRequest lifts the freeze. Confirm is typed by the one who asks.
type LiftRequest struct {
	Confirm string `json:"confirm"`
}

func (s *Server) freezeRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/config/freeze", OperationID: "config.freeze", Summary: "Whether the configuration is frozen because this node or its pair is being upgraded, and why",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: freeze.State{}, Handler: s.freezeState},
		{Method: http.MethodPost, Path: "/v1/config/freeze/lift", OperationID: "config.freeze.lift",
			Summary: "Lift the freeze of the configuration for an hour, for a change that cannot wait for the end of the upgrade; confirm must be \"" + liftConfirmation + "\"",
			Auth:    AuthPermission, Permission: auth.PermUpgrade, Request: LiftRequest{}, Response: freeze.State{}, Audited: true, Handler: s.freezeLift},
	}
}

func (s *Server) freezeState(*Call) (any, error) {
	if s.deps.Freeze == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this service does not know of upgrades")
	}
	return s.deps.Freeze.State(), nil
}

func (s *Server) freezeLift(c *Call) (any, error) {
	if s.deps.Freeze == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this service does not know of upgrades")
	}
	if c.Body.(*LiftRequest).Confirm != liftConfirmation {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "the two nodes of the pair may run different releases, and a change can be lost if the upgrade is undone: confirm must be %q", liftConfirmation)
	}
	st := s.deps.Freeze.State()
	if st.Reason == "" {
		return nil, errf(http.StatusConflict, "not_frozen", "the configuration is not frozen")
	}
	c.Note("why_frozen", st.Reason)
	c.Note("until", s.deps.Freeze.LiftFor(c.P.Name).UTC().Format(time.RFC3339))
	return s.deps.Freeze.State(), nil
}
