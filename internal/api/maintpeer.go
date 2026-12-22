// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
)

// The maintenance of the standby from the active node (docs/MAINTENANCE.md). The operator of a pair works at its management address, which is always the active
// node's, and the active node is never quiesced: so that node asks its standby, over the authenticated link of the pair (the HA service's relay, with the key of the
// pair), to quiesce or to resume. The standby carries the command out with its own maintenance helper and every rule that helper has, so a standby that is not fresh,
// or a pair that is not healthy, is refused there. No account or credential is added: it is the operator's own permission, here, that asks.

// PeerMaintenanceResponse says the standby did what it was asked.
type PeerMaintenanceResponse struct {
	// Action is quiesce or resume, Code the answer of a quiesce, State done.
	Action string `json:"action"`
	Code   int    `json:"code,omitempty"`
	State  string `json:"state"`
}

// peerTime is how long the active node waits for the standby: its helper needs up to a minute, and the relay of the standby gives its management service 80 s.
const peerTime = 100 * time.Second

func (s *Server) peerMaintenanceRoutes() []Route {
	return []Route{
		{Method: http.MethodPost, Path: "/v1/maintenance/peer/quiesce", OperationID: "maintenance.peer.quiesce",
			Summary: "From the active node of a pair: make the standby refuse new calls, EMERGENCY CALLS INCLUDED, with the SIP answer code (480, 486, 488, 500, 502, 503 or 504; default 503); the standby does it with its own rules",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: MaintenanceRequest{}, Response: PeerMaintenanceResponse{}, Audited: true, LongRunning: true, Handler: s.peerQuiesce},
		{Method: http.MethodPost, Path: "/v1/maintenance/peer/cancel", OperationID: "maintenance.peer.cancel", Summary: "From the active node of a pair: make the standby take calls again",
			Auth: AuthPermission, Permission: auth.PermMaintenance, Response: PeerMaintenanceResponse{}, Audited: true, LongRunning: true, RestoresService: true, Handler: s.peerCancel},
	}
}

func (s *Server) peerQuiesce(c *Call) (any, error) {
	code := c.Body.(*MaintenanceRequest).Code
	if code == 0 {
		code = render.DefaultDrainCode
	}
	c.Target("maintenance.peer")
	c.Note("code", strconv.Itoa(code))
	if !slices.Contains(render.DrainCodes, code) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "the answer of a quiesced SBC is one of %v", render.DrainCodes)
	}
	return s.askPeer(c, replica.MaintQuiesce, code)
}

func (s *Server) peerCancel(c *Call) (any, error) {
	c.Target("maintenance.peer")
	return s.askPeer(c, replica.MaintResume, 0)
}

// askPeer checks that this node is the active node of a pair and sees its standby, and asks it.
func (s *Server) askPeer(c *Call, action string, code int) (any, error) {
	if s.deps.PeerMaintenance == nil || s.deps.Role == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host is not a node of a pair")
	}
	role, configured, err := s.deps.Role()
	if !configured && err == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host is not a node of a pair")
	}
	if err != nil || role != "active" {
		return nil, errf(http.StatusConflict, "refused", "this node is not the active node of the pair (or its role is not known): the standby is asked from the active node, at the management address of the pair; on the standby itself, quiesce this node from its own Maintenance page")
	}
	c.Note("node_role", role)
	if why := s.peerNotThere(action); why != "" {
		return nil, errf(http.StatusConflict, "refused", "%s", why)
	}
	if !s.peerBusy.TryLock() {
		return nil, errf(http.StatusConflict, "busy", "another request to the standby is being handled: try again when it has answered")
	}
	defer s.peerBusy.Unlock()
	ctx, cancel := context.WithTimeout(c.R.Context(), peerTime)
	defer cancel()
	err = s.deps.PeerMaintenance(ctx, action, code)
	var refused *replica.PeerRefused
	switch {
	case err == nil:
		return PeerMaintenanceResponse{Action: action, Code: code, State: "done"}, nil
	case errors.As(err, &refused):
		return nil, errf(http.StatusConflict, "refused", "the standby refused: %s", cleanMessage(refused.Reason, 300))
	case errors.Is(err, replica.ErrPeerUnreachable):
		c.Note("outcome", "uncertain")
		return nil, errf(http.StatusServiceUnavailable, "unavailable", "the standby did not answer: it may be off, or the link of the pair is down; look at the pair panel (the request may still have been carried out)")
	}
	s.deps.Logf("api: maintenance of the standby: %v", err) // what the host said stays in the log
	return nil, errf(http.StatusServiceUnavailable, "unavailable", "the HA service did not take the request")
}

// peerNotThere says why the other node is not asked: it is not heard on any path, or (for a quiesce) it is not seen as the standby. Empty when it may be asked.
func (s *Server) peerNotThere(action string) string {
	if s.deps.HAInfo == nil {
		return "the state of the standby is not known"
	}
	p := s.deps.HAInfo().Pair
	if p == nil {
		return "the state of the standby is not known (the HA service has published nothing fresh)"
	}
	up := false
	for _, pp := range p.Peer.Paths {
		up = up || pp.Up
	}
	switch {
	case !up:
		return "the standby is not online (no heartbeat path is up): it is not asked"
	case action == replica.MaintQuiesce && p.Peer.Role != "standby":
		return "the other node is not the standby (it is " + cleanMessage(p.Peer.Role, 24) + "): it is not asked to quiesce"
	}
	return ""
}

// CarryOut is what the standby does with a command of the active node (internal/cfgstore, "maint" requests): it asks its own helper, one request at a time, as the
// operator's own quiesce does. A refusal is returned with the text "maint: ..." that the active node is told as it is; what the host said stays in the log (logf).
func (m *Maintenance) CarryOut(action string, code int, logf func(string, ...any)) error {
	if m == nil || m.Helper == nil {
		return errors.New("maint: the maintenance helper of the standby cannot be asked")
	}
	var do func() error
	switch {
	case action == replica.MaintQuiesce && slices.Contains(render.DrainCodes, code):
		do = func() error { return m.Helper.Quiesce(code) }
	case action == replica.MaintResume && code == 0:
		do = m.Helper.Resume
	default:
		return errors.New("maint: that is not a command the standby carries out")
	}
	if !m.busy.TryLock() {
		return errors.New("maint: another maintenance request is being handled on the standby: try again when it has answered")
	}
	defer m.busy.Unlock()
	err := do()
	var late *applyspool.TimeoutError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, applyspool.ErrRefused):
		return errors.New("maint: " + cleanMessage(err.Error(), 280))
	case errors.As(err, &late) && late.Taken:
		return errors.New("maint: the maintenance helper of the standby has not answered: the request may still be carried out, look at the pair")
	case errors.As(err, &late):
		return errors.New("maint: the maintenance helper of the standby did not take the request")
	}
	logf("api: maintenance of the standby for its peer: %v", err)
	return errors.New("maint: the command failed on the standby (see its log)")
}
