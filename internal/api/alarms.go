// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
)

// AlarmsResponse is the alarms: those active now (the most severe first) and the newest that were cleared.
type AlarmsResponse struct {
	Active  []alarm.Alarm `json:"active"`
	History []alarm.Alarm `json:"history"`
	// Dropped is how many events for the delivery channels were dropped because their queue was full.
	Dropped uint64 `json:"dropped_events,omitempty"`
}

// AlarmSummary is the count of active alarms by severity, in the status.
type AlarmSummary struct {
	Critical int `json:"critical"`
	Major    int `json:"major"`
	Minor    int `json:"minor"`
	Warning  int `json:"warning"`
	Info     int `json:"info"`
	// Unacknowledged counts the active alarms nobody has acknowledged.
	Unacknowledged int `json:"unacknowledged"`
}

func summarize(active []alarm.Alarm) *AlarmSummary {
	s := &AlarmSummary{}
	for _, a := range active {
		switch a.Severity {
		case alarm.Critical:
			s.Critical++
		case alarm.Major:
			s.Major++
		case alarm.Minor:
			s.Minor++
		case alarm.Warning:
			s.Warning++
		case alarm.Info:
			s.Info++
		}
		if !a.Acked {
			s.Unacknowledged++
		}
	}
	return s
}

func (s *Server) alarmRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/alarms", OperationID: "alarms.list", Summary: "The active alarms and the newest cleared ones (query: history, 0 to 500, default 20)",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: AlarmsResponse{}, Handler: s.alarmList},
		{Method: http.MethodPost, Path: "/v1/alarms/{seq}/ack", OperationID: "alarms.ack", Summary: "Say that you have seen an active alarm (it stays active until its condition goes)",
			Auth: AuthPermission, Permission: auth.PermAlarmAck, Audited: true, Handler: s.alarmAck},
	}
}

func (s *Server) alarmList(c *Call) (any, error) {
	if s.deps.Alarms == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this service keeps no alarms")
	}
	n := 20
	if v := c.R.URL.Query().Get("history"); v != "" {
		k, err := strconv.Atoi(v)
		if err != nil || k < 0 || k > alarm.MaxHistory {
			return nil, errf(http.StatusBadRequest, "invalid", "history is 0 to %d", alarm.MaxHistory)
		}
		n = k
	}
	return AlarmsResponse{Active: s.deps.Alarms.Active(), History: s.deps.Alarms.History(n), Dropped: s.deps.Alarms.Dropped()}, nil
}

func (s *Server) alarmAck(c *Call) (any, error) {
	if s.deps.Alarms == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this service keeps no alarms")
	}
	seq, err := strconv.ParseUint(c.R.PathValue("seq"), 10, 64)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "an alarm is named by its number")
	}
	c.Target(fmt.Sprintf("alarm:%d", seq))
	switch err := s.deps.Alarms.Ack(seq, c.P.Name); {
	case err == nil:
		return nil, nil
	case errors.Is(err, alarm.ErrNotActive):
		return nil, errf(http.StatusNotFound, "not_found", "there is no active alarm %d", seq)
	default:
		s.deps.Logf("api: acknowledging an alarm: %v", err)
		return nil, errf(http.StatusInternalServerError, "alarm_state_unwritable", "the acknowledgement could not be kept")
	}
}

// alarmManaged are the alarms the service itself decides from what it knows (the license, the audit log): it raises them while the
// condition is true and clears them when it is not. Others (the probes of the signalling service) are raised by their own sources.
var alarmManaged = []string{"license.grace", "license.expired", "license.support_ended", "license.build_grace", "license.build_not_covered",
	"license.clock", "license.time_sources", "audit.forward.failing", "audit.rotation.failing"}

// AlarmConditions are the alarms that are true for what the service knows now. A nil license or forwarding status is nothing known.
func AlarmConditions(l *LicenseStatus, f *ForwardStatus, rotationFailing bool) []alarm.Condition {
	var out []alarm.Condition
	add := func(id, detail string) { out = append(out, alarm.Condition{ID: id, Detail: detail}) }
	if l != nil {
		switch l.State {
		case "grace":
			add("license.grace", "the grace period ends "+l.GraceEnds.UTC().Format("2006-01-02"))
		case "expired":
			add("license.expired", "")
		case "support_ended":
			add("license.support_ended", "")
		case "build_grace":
			add("license.build_grace", "the grace period ends "+l.GraceEnds.UTC().Format("2006-01-02"))
		case "build_not_covered":
			add("license.build_not_covered", "")
		case "clock_locked":
			add("license.clock", "the license clock guard is locked")
		}
		if l.Clock != nil && l.Clock.Mode != "ok" && l.State != "clock_locked" {
			add("license.clock", "the clock was found to have gone back ("+strconv.FormatInt(l.Clock.BehindSeconds, 10)+" s)")
		}
		if t := l.TimeSources; t != nil && (t.State == "unexpected" || t.State == "missing") {
			add("license.time_sources", "time sources: "+t.State)
		}
	}
	if f != nil && f.Error != "" {
		add("audit.forward.failing", "")
	}
	if rotationFailing {
		add("audit.rotation.failing", "")
	}
	return out
}

// SyncAlarms raises and clears the alarms the service decides itself, from the license and the audit log as the status route shows them.
func (s *Server) SyncAlarms() error {
	if s.deps.Alarms == nil {
		return nil
	}
	var l *LicenseStatus
	if s.deps.License != nil {
		v := s.deps.License()
		l = &v
	}
	var f *ForwardStatus
	if s.deps.AuditForward != nil {
		v := s.deps.AuditForward()
		f = &v
	}
	conds := AlarmConditions(l, f, s.deps.Audit.RotateError() != nil)
	managed := append([]string(nil), alarmManaged...)
	s.deps.Alarms.Flush()                             // a failure that has ended is not reported
	if err := s.deps.Alarms.SaveError(); err != nil { // the alarms are held in memory and delivered; this says they are not on disk
		conds = append(conds, alarm.Condition{ID: "alarm.state.unsaved", Detail: "the alarm state cannot be written: " + err.Error()})
	}
	managed = append(managed, "alarm.state.unsaved")
	s.authAl.seed(s.deps.Now(), s.deps.Alarms.Active())
	s.scanHostChanges()
	mark := s.authAl.takeMark() // taken before the conditions are made: they hold the changes that the mark covers
	conds = append(conds, s.authAl.conditions(s.deps.Now())...)
	managed = append(managed, authIDs...)
	if len(s.deps.DiskPaths) > 0 {
		s.disk.seed(s.deps.Alarms.Active())
		dc, errs := s.disk.conditions()
		for _, e := range errs {
			s.deps.Logf("api: disk: %s", e)
		}
		conds = append(conds, dc...)
		managed = append(managed, diskIDs...)
	}
	conds = append(conds, webCertConditions(s.deps.ServedCert, s.deps.Now())...)
	managed = append(managed, webCertIDs...)
	if s.deps.BootOpen != nil {
		if s.deps.BootOpen() {
			conds = append(conds, alarm.Condition{ID: "system.boot.open", Detail: "the boot menu is not the one of the SBC: install the SBC again from the ISO, and restore a backup"})
		}
		managed = append(managed, "system.boot.open")
	}
	if s.deps.NotChecked != nil {
		if l := s.deps.NotChecked(); len(l) > 0 {
			conds = append(conds, alarm.Condition{ID: "system.close.unchecked", Detail: console.CleanLine(strings.Join(l, "; "), 500)})
		}
		managed = append(managed, "system.close.unchecked")
	}
	if s.deps.ConsoleRecords != nil {
		if l := s.deps.ConsoleRecords(); len(l) > 0 {
			conds = append(conds, alarm.Condition{ID: "audit.console.records", Detail: console.CleanLine(strings.Join(l, " "), 500)})
		}
		managed = append(managed, "audit.console.records")
	}
	if s.deps.RevertWaiting != nil {
		if why, waits := s.deps.RevertWaiting(); waits {
			conds = append(conds, alarm.Condition{ID: "config.revert.waits", Detail: why})
		}
		managed = append(managed, "config.revert.waits")
	}
	if s.deps.ServicesStale != nil {
		if is, _ := s.deps.ServicesStale(); is {
			conds = append(conds, alarm.Condition{ID: "config.services.stale", Detail: "a restart failed and was not taken back, and nothing restarts the services by itself: " +
				"a rollback to the running version does (config rollback VERSION in the console of the SBC). It asks first where that costs audio"})
		}
		managed = append(managed, "config.services.stale")
	}
	if s.deps.NotTakenBack != nil {
		if l := s.deps.NotTakenBack(); len(l) > 0 {
			conds = append(conds, alarm.Condition{ID: "config.takeback.failed", Detail: console.CleanLine(strings.Join(l, " "), 500)})
		}
		managed = append(managed, "config.takeback.failed")
	}
	if s.deps.CertLacks != nil {
		if a := s.deps.CertLacks(); a != "" {
			conds = append(conds, alarm.Condition{ID: "tls.cert.name", Detail: "the certificate of the web interface and the API does not name the management address " + a +
				": clients that verify it refuse the connection there (certificate request in the console of the SBC makes a request that names it)"})
		}
		managed = append(managed, "tls.cert.name")
	}
	if s.deps.Signalling != nil {
		st, err := s.deps.Signalling()
		var trunks []string
		if s.deps.TLSTrunks != nil {
			trunks = s.deps.TLSTrunks()
		}
		s.sig.seed(s.deps.Now(), s.deps.Alarms.Active())
		sc, ids := s.sig.conditions(s.deps.Now(), st, err, trunks)
		conds = append(conds, sc...)
		managed = append(managed, ids...)
		// known only from a current status and a license: otherwise an alarm that was raised stays
		if err == nil && st.Dialogs != nil && l != nil {
			if d := callsFullDetail(*l, st.Dialogs.Count); d != "" {
				conds = append(conds, alarm.Condition{ID: callsFullAlarm, Detail: d})
			}
			managed = append(managed, callsFullAlarm)
		}
		var named []NamedHost
		if s.deps.NamedHosts != nil {
			named = s.deps.NamedHosts()
		}
		dc, ids := s.sig.dns(s.deps.Now(), st, err, named)
		conds = append(conds, dc...)
		managed = append(managed, ids...)
	}
	if s.deps.Maintenance != nil {
		mc, ids := s.maintenanceConditions()
		conds = append(conds, mc...)
		managed = append(managed, ids...)
	}
	if s.deps.I3 != nil {
		ic, ids := s.i3Conditions()
		conds = append(conds, ic...)
		managed = append(managed, ids...)
	}
	if s.deps.MSRP != nil {
		mc, ids := s.msrpConditions()
		conds = append(conds, mc...)
		managed = append(managed, ids...)
	}
	if s.deps.SIPREC != nil {
		sc, ids := s.siprecConditions()
		conds = append(conds, sc...)
		managed = append(managed, ids...)
	}
	if s.deps.SNMP != nil {
		sc, ids := s.snmpConditions()
		conds = append(conds, sc...)
		managed = append(managed, ids...)
	}
	if s.deps.MediaFilter != nil {
		wanted, st, err := s.deps.MediaFilter()
		conds = append(conds, mediaFilterConditions(s.deps.Now(), wanted, st, err)...)
		managed = append(managed, mediaFilterIDs...)
	}
	if s.deps.CDRStatus != nil {
		cc, ids := s.cdrConditions()
		conds = append(conds, cc...)
		managed = append(managed, ids...)
	}
	if s.deps.HA != nil {
		hc, ids := s.haConditions()
		conds = append(conds, hc...)
		managed = append(managed, ids...)
	}
	managed = append(managed, replica.IDs()...) // an alarm of an earlier run ends when replication is off
	if s.deps.Replica != nil {
		conds = append(conds, s.deps.Replica()...)
	}
	if s.deps.CRLContexts != nil && s.deps.CRLInstall != nil {
		cc, ids, why := s.crlConditions()
		conds = append(conds, cc...)
		managed = append(managed, ids...)
		if why != "" {
			defer s.reapplyForLists(why)
		}
	}
	if s.deps.OCSPCerts != nil && s.deps.OCSPInstall != nil {
		oc, ids := s.ocspConditionsOf()
		conds = append(conds, oc...)
		managed = append(managed, ids...)
	}
	err := s.deps.Alarms.Sync(managed, conds)
	if mark != 0 {
		if err != nil {
			s.authAl.putMark(mark)
		} else if s.deps.Alarms.SaveError() != nil {
			s.authAl.putMark(mark) // the alarms are only in memory: a restart would lose them, and the log must not say they were told
		} else {
			s.writeMark(mark)
		}
	}
	return err
}

// haConditions are the alarms of the HA service, from the status it published. A status that is not current (old, missing, not right) leaves the alarms that are
// raised as they are, since it does not say they are over, and is itself an alarm; a node that is not in a pair has none of them.
func (s *Server) haConditions() ([]alarm.Condition, []string) {
	conds, configured, err := s.deps.HA()
	switch {
	case !configured:
		return nil, ha.ManagedIDs()
	case err != nil:
		why := err.Error()
		if len(why) > 200 {
			why = why[:200] + "..."
		}
		if !errors.Is(err, ha.ErrStatusStale) {
			s.deps.Logf("api: ha status: %s", why)
		}
		return []alarm.Condition{{ID: ha.StatusUnknownID, Detail: "the HA service's status is not current: " + why}}, []string{ha.StatusUnknownID}
	}
	return conds, ha.ManagedIDs()
}
