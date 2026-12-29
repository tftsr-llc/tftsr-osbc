// SPDX-License-Identifier: AGPL-3.0-only

package metricshist

import "regexp"

// Line is one line of a chart, or the one value of a status tile.
type Line struct {
	// Name is the line's name in the legend when it is one line; for a line that is split by a label (Label set) the names are the label's values.
	Name   string
	Metric string
	// Label is the one label the metric is split by; empty for a metric with no label.
	Label string
	// Values is the label values that are kept (nil: any value of a plain name, up to MaxLabelValues).
	Values []string
	// Sum makes one line of all the values of the label.
	Sum bool
}

// Panel is one chart or tile of a dashboard.
type Panel struct {
	ID    string
	Title string
	// Unit is one of count, percent, per_second, per_hour, seconds (numbers), updown, yesno, active, failing (0 or 1), text (the page shows Text).
	Unit string
	Kind string // "stat" (a tile with the last value) or "line"
	// Scale multiplies each value (3600 turns a rate per second into one per hour); 0 is 1.
	Scale float64
	Lines []Line
	// TextMetric and TextLabel say which label of which metric a text tile shows.
	TextMetric, TextLabel string
	// Own marks a panel that is not a panel of the Grafana dashboard of the same name by the same title (a few are made to fit one node).
	Own bool
}

// Dashboard is the charts of one of the shipped dashboards (internal/dashboards): the same uid and title.
type Dashboard struct {
	UID    string
	Title  string
	Panels []Panel
}

var sevs = []string{"critical", "major", "minor", "warning", "info"}
var severities = sevs

func g(name, metric string) []Line { return []Line{{Name: name, Metric: metric}} }

func stat(id, title, unit, metric string) Panel {
	return Panel{ID: id, Title: title, Unit: unit, Kind: "stat", Lines: g("value", metric)}
}
func line(id, title, unit string, lines ...Line) Panel {
	return Panel{ID: id, Title: title, Unit: unit, Kind: "line", Lines: lines}
}
func text(id, title, metric, label string) Panel {
	return Panel{ID: id, Title: title, Unit: "text", Kind: "stat", TextMetric: metric, TextLabel: label}
}
func by(metric, label string, values ...string) Line {
	return Line{Metric: metric, Label: label, Values: values}
}

var (
	refusedKinds   = []string{"cac_refused", "cps_refused", "license_refused", "rate_refused_source", "rate_refused_global", "tls_gate_refused", "restart_refused", "dns_refused"}
	emergRefused   = []string{"cac_refused_emergency", "license_refused_emergency", "emergency_refused_cap", "emergency_refused_source", "emergency_guarantee_refused", "tls_gate_refused_emergency", "dns_refused_emergency"}
	emergAdmitted  = []string{"emergency_admitted", "cac_exceeded_emergency", "license_exceeded_emergency"}
	failoverKinds  = []string{"route_skipped", "route_failover", "route_failover_unavailable", "route_failover_unavailable_emergency"}
	events         = "osbc_signalling_events_total"
	memoryAndPorts = func() []Panel {
		return []Panel{
			line("memory", "Memory of the signalling service (%)", "percent", g("memory", "osbc_signalling_memory_used_percent")...),
			line("ports", "Ports of the media relay (%)", "percent", g("ports", "osbc_media_relay_ports_used_percent")...),
		}
	}
	perHour = func(p Panel) Panel { p.Scale = 3600; return p }
)

// dashboards are the charts of the five shipped dashboards, in their order. A test keeps each metric in them one that the Grafana dashboard of the same
// uid queries (or one derived here), and each title one of its panels (a panel marked Own aside).
var dashboardSpecs = []Dashboard{
	{UID: "osbc-overview", Title: "OSBC: overview and health", Panels: append(append([]Panel{
		stat("api", "Management API", "updown", "osbc_up"),
		stat("signalling", "Signalling", "updown", "osbc_signalling_up"),
		stat("relay", "Media relay", "updown", "osbc_media_relay_up"),
		stat("takes_calls", "Takes new calls", "yesno", "osbc_takes_calls"),
		stat("calls_now", "Calls up", "count", "osbc_calls_up"),
		stat("alarms_total", "Active alarms", "count", "osbc_alarms_active_total"),
		line("calls", "Calls up", "count", g("calls up", "osbc_calls_up")...),
		line("alarms", "Alarms by severity", "count", by("osbc_alarms_active", "severity", sevs...)),
	}, memoryAndPorts()...), []Panel{
		perHour(line("restarts", "Restarts of the signalling service (per hour)", "per_hour", g("restarts", "osbc_signalling_restarts_total")...)),
		text("license_state", "License", "osbc_license_state", "state"),
		stat("license_sessions", "License sessions", "count", "osbc_license_sessions_max"),
		text("version", "Version", "osbc_build_info", "version"),
	}...)},
	{UID: "osbc-calls", Title: "OSBC: calls and capacity", Panels: append([]Panel{
		stat("calls_now", "Calls up", "count", "osbc_calls_up"),
		stat("sessions_max", "Sessions the license allows", "count", "osbc_license_sessions_max"),
		stat("unlimited", "Unlimited sessions", "yesno", "osbc_license_sessions_unlimited"),
		stat("license_use", "License use (%)", "percent", "osbc_license_use_percent"),
		{ID: "refused_hour", Title: "Calls refused (per hour)", Unit: "per_hour", Kind: "stat", Scale: 3600, Own: true, Lines: []Line{{Name: "value", Metric: events, Label: "kind", Values: refusedKinds, Sum: true}}},
		line("calls_limit", "Calls up and the license limit", "count", Line{Name: "calls up", Metric: "osbc_calls_up"}, Line{Name: "license limit", Metric: "osbc_license_limit"}),
		line("attempts", "Call attempts (per second)", "per_second", g("call attempts", "osbc_call_attempts_total")...),
		line("refused", "Refused calls by reason (per second)", "per_second", by(events, "kind", refusedKinds...)),
		line("refused_emergency", "Refused emergency calls (per second)", "per_second", by(events, "kind", emergRefused...)),
		line("emergency_ok", "Emergency calls let through (per second)", "per_second", by(events, "kind", emergAdmitted...)),
		line("over_limit", "Emergency calls let in over a limit (per second)", "per_second", by(events, "kind", "cac_exceeded_emergency", "license_exceeded_emergency")),
	}, memoryAndPorts()...)},
	{UID: "osbc-signalling", Title: "OSBC: signalling and media relay", Panels: append([]Panel{
		stat("signalling", "Signalling", "updown", "osbc_signalling_up"),
		stat("relay", "Media relay", "updown", "osbc_media_relay_up"),
		stat("status_ok", "Status is current", "yesno", "osbc_signalling_status_available"),
		stat("counters_ok", "Counters could be read", "yesno", "osbc_signalling_counters_available"),
		stat("status_age", "Age of the status", "seconds", "osbc_signalling_status_age_seconds"),
		{ID: "restarts_hour", Title: "Restarts (per hour)", Unit: "per_hour", Kind: "stat", Scale: 3600, Own: true, Lines: g("value", "osbc_signalling_restarts_total")},
		line("counters", "Counters of the signalling service (per second)", "per_second", by(events, "kind")),
		line("failovers", "Route failovers (per second)", "per_second", by(events, "kind", failoverKinds...)),
		line("tls", "Verified addresses of TLS trunks", "count", by("osbc_tls_trunk_addresses_verified", "trunk")),
	}, append(memoryAndPorts(),
		line("lost", "LoST requests by outcome (per second)", "per_second", by("osbc_lost_requests_total", "outcome")))...)},
	{UID: "osbc-alarms", Title: "OSBC: alarms", Panels: []Panel{
		stat("critical", "Critical", "count", ""), stat("major", "Major", "count", ""), stat("minor", "Minor", "count", ""),
		stat("warning", "Warning", "count", ""), stat("info", "Info", "count", ""),
		stat("unack", "Unacknowledged", "count", "osbc_alarms_unacknowledged"),
		line("by_severity", "Alarms by severity", "count", by("osbc_alarms_active", "severity", sevs...)),
		line("pending", "Events waiting for the channels", "count", g("waiting", "osbc_alarm_events_pending")...),
		perHour(line("dropped", "Events dropped (per hour)", "per_hour", g("dropped", "osbc_alarm_events_dropped_total")...)),
		perHour(line("rejected", "Events a channel refused (per hour)", "per_hour", by("osbc_alarm_events_rejected_total", "channel"))),
		line("audit_lag", "Audit forwarding lag (records)", "count", g("lag", "osbc_audit_forward_lag")...),
		stat("audit_failing", "Audit forwarding", "failing", "osbc_audit_forward_failing"),
		stat("audit_connected", "Audit collector connected", "yesno", "osbc_audit_forward_connected"),
	}},
	{UID: "osbc-ha", Title: "OSBC: high-availability pair", Panels: []Panel{
		stat("active_node", "Active node", "active", "osbc_ha_active"),
		stat("term", "Term", "count", "osbc_ha_term"),
		{ID: "paths_now", Title: "Heartbeat paths", Unit: "updown", Kind: "stat", Lines: []Line{by("osbc_ha_peer_path_up", "path")}},
		stat("takes_calls", "Takes new calls", "yesno", "osbc_takes_calls"),
		line("who", "Who is active", "active", g("this node", "osbc_ha_active")...),
		line("paths", "Heartbeat paths to the peer", "updown", by("osbc_ha_peer_path_up", "path")),
		{ID: "term_line", Title: "Term of this node", Unit: "count", Kind: "line", Own: true, Lines: g("term", "osbc_ha_term")},
		{ID: "calls", Title: "Calls up", Unit: "count", Kind: "line", Own: true, Lines: g("calls up", "osbc_calls_up")},
		perHour(line("restarts", "Restarts of the signalling service (per hour)", "per_hour", g("restarts", "osbc_signalling_restarts_total")...)),
	}},
}

func init() {
	// the five severity tiles of the alarms dashboard are one value of osbc_alarms_active each
	for i := range dashboardSpecs {
		if dashboardSpecs[i].UID != "osbc-alarms" {
			continue
		}
		for j := range dashboardSpecs[i].Panels {
			p := &dashboardSpecs[i].Panels[j]
			if p.Kind == "stat" && len(p.Lines) == 1 && p.Lines[0].Metric == "" {
				p.Lines = []Line{{Name: "value", Metric: "osbc_alarms_active", Label: "severity", Values: []string{p.ID}}}
			}
		}
	}
}

// derived are the series made here from others of the same sample.
var derived = map[string]bool{
	"osbc_license_use_percent": true, "osbc_license_limit": true, "osbc_audit_forward_lag": true, "osbc_takes_calls": true, "osbc_alarms_active_total": true,
}

var (
	labelValueRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	textRe       = regexp.MustCompile(`^[A-Za-z0-9_.+ -]{1,40}$`)
)

type track struct {
	label  string
	values map[string]bool // nil: any value that is a plain name
	pinned map[string]bool // the values a chart names: they are kept whatever the cap
}

// tracked is what the sampler keeps: the metrics of the panels, the one label each is split by, and the values of that label that are asked for.
var (
	tracked  = map[string]*track{}
	textKeys = map[string]string{} // metric -> label
)

func init() {
	for _, d := range dashboardSpecs {
		for _, p := range d.Panels {
			if p.TextMetric != "" {
				textKeys[p.TextMetric] = p.TextLabel
			}
			for _, l := range p.Lines {
				t := tracked[l.Metric]
				if t == nil {
					t = &track{label: l.Label, values: map[string]bool{}, pinned: map[string]bool{}}
					tracked[l.Metric] = t
				}
				if t.label != l.Label {
					panic("metricshist: " + l.Metric + " is split by two labels")
				}
				for _, v := range l.Values {
					t.pinned[v] = true
				}
				switch {
				case l.Label != "" && l.Values == nil:
					t.values = nil
				case t.values != nil:
					for _, v := range l.Values {
						t.values[v] = true
					}
				}
			}
		}
	}
}

// Dashboards is the charts of the shipped dashboards (a copy).
func Dashboards() []Dashboard { return append([]Dashboard(nil), dashboardSpecs...) }
