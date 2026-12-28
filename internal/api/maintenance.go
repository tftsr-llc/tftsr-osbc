// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// Maintenance is how the service quiesces the SBC (docs/MAINTENANCE.md): through the root helper, and what that helper recorded.
type Maintenance struct {
	Helper applyspool.Maintainer
	Record func() (maint.Record, error)

	busy    sync.Mutex // the spool holds one request
	mu      sync.Mutex
	drained time.Time // the quiesce whose drain is in the audit log
}

// Leftovers asks the helper how many sessions of the media relay without a call record carry audio now. Without an answer it is not known.
func (m *Maintenance) Leftovers() relay.Leftovers {
	unknown := relay.Leftovers{Sessions: -1}
	if m.Helper == nil || !m.busy.TryLock() { // the spool holds one request
		return unknown
	}
	defer m.busy.Unlock()
	l, err := m.Helper.Leftovers()
	if err != nil {
		return unknown
	}
	return l
}

// MaintenanceRequest is a quiesce. Code is the SIP answer new calls get: 503 when it is left out.
type MaintenanceRequest struct {
	Code int `json:"code,omitempty"`
}

// ForceRequest ends the calls that are left. Confirm is typed by the one who asks.
type ForceRequest struct {
	Confirm string `json:"confirm"`
}

const forceConfirmation = "END ALL CALLS"

// sourceConfirmation is typed by the one who ends every ringing call from an address.
const sourceConfirmation = "END RINGING CALLS"

// EndCallRequest ends the calls with one Call-ID, or every ringing call from one source address: one of the two.
type EndCallRequest struct {
	CallID string `json:"call_id,omitempty"`
	Source string `json:"source,omitempty"`
	// Confirm is needed with Source: it must be "END RINGING CALLS".
	Confirm string `json:"confirm,omitempty"`
}

// MaintenanceResponse is the state of the maintenance of the SBC (maint.Report).
type MaintenanceResponse maint.Report

const maintAlarm = "maintenance.quiesced"

func (s *Server) maintenanceRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/maintenance", OperationID: "maintenance.status", Summary: "Whether the SBC is quiesced, and whether the calls that were up have ended",
			Auth: AuthPermission, Permission: auth.PermMaintenanceRead, Response: MaintenanceResponse{}, Handler: s.maintenanceStatus},
		{Method: http.MethodPost, Path: "/v1/maintenance/quiesce", OperationID: "maintenance.quiesce",
			Summary: "Refuse new calls, EMERGENCY CALLS INCLUDED, with the SIP answer code (480, 486, 488, 500, 502, 503 or 504; default 503); calls that are up go on",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: MaintenanceRequest{}, Response: MaintenanceResponse{}, Audited: true, LongRunning: true, Handler: s.maintenanceQuiesce},
		{Method: http.MethodPost, Path: "/v1/maintenance/force", OperationID: "maintenance.force",
			Summary: "End the calls that are left of a quiesce, EMERGENCY CALLS INCLUDED; confirm must be \"" + forceConfirmation + "\"",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: ForceRequest{}, Response: MaintenanceResponse{}, Audited: true, LongRunning: true, Handler: s.maintenanceForce},
		{Method: http.MethodGet, Path: "/v1/calls", OperationID: "calls.list", Summary: "The calls that are up, the oldest first: Call-ID, trunk and age",
			Auth: AuthPermission, Permission: auth.PermMaintenanceRead, Response: CallsResponse{}, Handler: s.callList},
		{Method: http.MethodPost, Path: "/v1/calls/end", OperationID: "calls.end",
			Summary: "End the calls with one Call-ID (a BYE to both sides, or a CANCEL while it rings), or every ringing call from one source address (confirm must be \"" + sourceConfirmation + "\"), EMERGENCY CALLS INCLUDED",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Request: EndCallRequest{}, Response: MaintenanceResponse{}, Audited: true, LongRunning: true, Handler: s.callEnd},
		{Method: http.MethodPost, Path: "/v1/maintenance/cancel", OperationID: "maintenance.cancel", Summary: "Take calls again",
			Auth: AuthPermission, Permission: auth.PermMaintenance, Response: MaintenanceResponse{}, Audited: true, LongRunning: true, RestoresService: true, Handler: s.maintenanceCancel},
	}
}

func (s *Server) maintenance() (*Maintenance, error) {
	if s.deps.Maintenance == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host has no maintenance helper")
	}
	return s.deps.Maintenance, nil
}

// asking is maintenance for a request to the helper.
func (s *Server) asking() (*Maintenance, error) {
	m, err := s.maintenance()
	if err == nil && m.Helper == nil {
		return nil, errf(http.StatusNotFound, "not_available", "the maintenance helper cannot be asked on this host (in the console of the SBC: maintenance resume)")
	}
	return m, err
}

// report puts what was asked beside what the services published.
func (s *Server) report() (maint.Report, error) {
	rec, err := s.deps.Maintenance.Record()
	if err != nil {
		return maint.Report{}, err
	}
	var st *sigstatus.Status
	if s.deps.Signalling != nil {
		if v, err := s.deps.Signalling(); err == nil {
			st = &v
		}
	}
	return maint.Evaluate(rec, st), nil
}

func (s *Server) maintenanceStatus(*Call) (any, error) {
	if _, err := s.maintenance(); err != nil {
		return nil, err
	}
	r, err := s.report()
	if err != nil {
		s.deps.Logf("api: maintenance: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "the record of the maintenance helper cannot be read")
	}
	return MaintenanceResponse(r), nil
}

func (s *Server) maintenanceQuiesce(c *Call) (any, error) {
	m, err := s.asking()
	if err != nil {
		return nil, err
	}
	code := c.Body.(*MaintenanceRequest).Code
	if code == 0 {
		code = render.DefaultDrainCode
	}
	c.Target("maintenance")
	c.Note("code", strconv.Itoa(code))
	if _, err := render.MaintenanceTable(code); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "the answer of a quiesced SBC is one of %v", render.DrainCodes)
	}
	return s.maintain(c, m, func() error { return m.Helper.Quiesce(code) })
}

func (s *Server) maintenanceCancel(c *Call) (any, error) {
	m, err := s.asking()
	if err != nil {
		return nil, err
	}
	c.Target("maintenance")
	return s.maintain(c, m, m.Helper.Resume)
}

func (s *Server) maintenanceForce(c *Call) (any, error) {
	m, err := s.asking()
	if err != nil {
		return nil, err
	}
	c.Target("maintenance")
	if c.Body.(*ForceRequest).Confirm != forceConfirmation {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "this ends every call that is up, emergency calls included: confirm must be %q", forceConfirmation)
	}
	if r, err := s.report(); err == nil && r.Calls != nil {
		c.Note("calls", strconv.Itoa(*r.Calls)) // as last counted
	}
	return s.maintain(c, m, m.Helper.Force)
}

func (s *Server) callEnd(c *Call) (any, error) {
	m, err := s.asking()
	if err != nil {
		return nil, err
	}
	req := c.Body.(*EndCallRequest)
	id := req.CallID
	if req.Source != "" {
		addr, err := netip.ParseAddr(req.Source)
		if err != nil || addr.Zone() != "" || id != "" {
			return nil, errf(http.StatusUnprocessableEntity, "invalid", "give a call_id, or a source that is an IP address, not both")
		}
		if req.Confirm != sourceConfirmation {
			return nil, errf(http.StatusUnprocessableEntity, "invalid", "this ends every ringing call from that address, emergency calls included: confirm must be %q", sourceConfirmation)
		}
		c.Target(addr.String())
		return s.maintain(c, m, func() error { return m.Helper.EndSource(addr.String()) })
	}
	if id == "" || len(id) > 1024 || strings.ContainsFunc(id, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "call_id must be a Call-ID: 1 to 1024 printable characters with no space")
	}
	c.Target(id)
	return s.maintain(c, m, func() error { return m.Helper.EndCall(id) })
}

func (s *Server) maintain(c *Call, m *Maintenance, do func() error) (any, error) {
	if !m.busy.TryLock() {
		return nil, errf(http.StatusConflict, "busy", "another maintenance request is being handled: try again when it has answered")
	}
	defer m.busy.Unlock()
	if err := do(); err != nil {
		var late *applyspool.TimeoutError
		switch {
		case errors.Is(err, applyspool.ErrRefused):
			return nil, errf(http.StatusConflict, "refused", "%s", cleanMessage(err.Error(), 500))
		case errors.As(err, &late) && late.Taken:
			c.Note("outcome", "uncertain")
			return nil, errf(http.StatusGatewayTimeout, "timeout", "the maintenance helper has not answered: the request may still be carried out, look at the status")
		case errors.As(err, &late):
			return nil, errf(http.StatusGatewayTimeout, "timeout", "the maintenance helper did not take the request (is osbc-maint.path active?)")
		}
		s.deps.Logf("api: maintenance: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "%s", cleanMessage(err.Error(), 500))
	}
	// it is done: a state that cannot be read now does not make it a failure
	r, err := s.report()
	if err != nil {
		s.deps.Logf("api: maintenance: %v", err)
		r = maint.Report{State: maint.Unknown, Detail: "done, and the record of the maintenance helper cannot be read"}
	}
	return MaintenanceResponse(r), nil
}

// maintenanceConditions: a critical alarm for as long as calls are refused, or a request is not in effect. With a record that cannot
// be read, what the service itself says still raises it, and nothing clears it. The first time a quiesce is seen drained it is written to the audit log.
func (s *Server) maintenanceConditions() ([]alarm.Condition, []string) {
	m := s.deps.Maintenance
	r, err := s.report()
	if err != nil {
		s.deps.Logf("api: maintenance: %v", err)
		if s.deps.Signalling != nil {
			if st, err := s.deps.Signalling(); err == nil && st.Maintenance != nil && *st.Maintenance != 0 {
				return []alarm.Condition{{ID: maintAlarm, Detail: refusing(*st.Maintenance)}}, []string{maintAlarm}
			}
		}
		return nil, nil
	}
	if r.State == maint.InService {
		return nil, []string{maintAlarm}
	}
	if r.State == maint.Drained && r.Since != nil {
		m.mu.Lock()
		if !m.drained.Equal(*r.Since) {
			_, err := s.deps.Audit.Append(audit.Event{Actor: "system", Action: "maintenance.drained", Target: "maintenance", Result: audit.ResultOK,
				Detail: map[string]string{"code": strconv.Itoa(r.Code), "since": r.Since.UTC().Format(time.RFC3339)}})
			if err == nil {
				m.drained = *r.Since
			} else {
				s.deps.Logf("api: maintenance: the drain is not in the audit log: %v", err)
			}
		}
		m.mu.Unlock()
	}
	detail := refusing(r.Code)
	if r.State == maint.NotInEffect {
		detail = "the signalling service does not do what the last maintenance request asked"
		if r.Since == nil && r.Code != 0 { // no quiesce on record
			detail = refusing(r.Code) + " with no quiesce: a shutdown or reboot waits for the calls, or a resume did not reach the signalling service"
		}
	}
	return []alarm.Condition{{ID: maintAlarm, Detail: detail}}, []string{maintAlarm}
}

func refusing(code int) string {
	return "new calls, emergency calls included, are refused with " + strconv.Itoa(code)
}
