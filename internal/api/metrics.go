// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// Text is a response that is plain text, not JSON (the metrics): its own content type and the bytes as they are.
type Text struct {
	ContentType string
	// Filename, when set, is the name a browser saves the body under (Content-Disposition: attachment). It is a name the service made, never one a caller gave.
	Filename string
	Body     []byte
}

// promContentType is the content type of the Prometheus text exposition format, version 0.0.4.
const promContentType = "text/plain; version=0.0.4; charset=utf-8"

func (s *Server) metricsRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/metrics", OperationID: "metrics", Summary: "The state of the SBC as Prometheus metrics (text exposition format 0.0.4); the same permission as the status",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: Text{}, Handler: s.metrics},
	}
}

func (s *Server) metrics(*Call) (any, error) {
	return Text{ContentType: promContentType, Body: []byte(s.collectMetrics(s.deps.Now()).text())}, nil
}

// OTLPMetrics is the metrics as an OTLP metrics request in JSON for the OTLP channels.
func (s *Server) OTLPMetrics(host string) []byte {
	now := s.deps.Now()
	b, err := s.collectMetrics(now).otlp(host, s.deps.Version, s.started, now)
	if err != nil {
		return nil
	}
	return b
}

// InfluxMetrics is the metrics as line protocol for the InfluxDB channels, tagged with the host's name.
func (s *Server) InfluxMetrics(host string) []byte {
	now := s.deps.Now()
	return s.collectMetrics(now).influx(host, now)
}

// callAttempts is the signalling service's counter of new calls (internal/render, route[FLOOD]): a metric of its own, not one of the events.
const callAttempts = "call_attempts"

// prom collects the metrics: families declared once with their samples, written as the text exposition format or as line protocol.
type prom struct {
	fams []*promFamily
}

type promFamily struct {
	name, typ, help string
	samples         []promSample
	// ownStart says this process counts the counter from when it started; the others (the signalling service's, systemd's) start at a time this
	// process does not know, and their points carry none.
	ownStart bool
	// readAt is when the counters were read, when that is not now (the signalling service's come with its published state); the history needs it for a rate.
	readAt time.Time
}

type promSample struct {
	name    string // the series' own name when it is not the family's (the _bucket, _sum and _count of a histogram)
	value   int64
	fvalue  float64 // the value when isFloat is set (the sum of a histogram)
	isFloat bool
	labels  []string // name/value pairs
}

// seriesName is the name of the series of a sample.
func (f *promFamily) seriesName(sm promSample) string {
	if sm.name != "" {
		return sm.name
	}
	return f.name
}

// number is the value as the exposition format writes it.
func (sm promSample) number() string {
	if sm.isFloat {
		return strconv.FormatFloat(sm.fvalue, 'g', -1, 64)
	}
	return strconv.FormatInt(sm.value, 10)
}

func (p *prom) family(name, typ, help string) {
	p.fams = append(p.fams, &promFamily{name: name, typ: typ, help: help})
}

// own marks the family declared last as a counter that this process counts.
func (p *prom) own() { p.fams[len(p.fams)-1].ownStart = true }

// read notes when the counters of the family declared last were read.
func (p *prom) read(at time.Time) { p.fams[len(p.fams)-1].readAt = at }

// sample adds one series to the family declared last. labels are name/value pairs.
func (p *prom) sample(name string, v int64, labels ...string) {
	f := p.fams[len(p.fams)-1]
	if f.name != name {
		panic("api: a sample of " + name + " in the family " + f.name) // a programming error, found by every test of the metrics
	}
	f.samples = append(f.samples, promSample{value: v, labels: labels})
}

// hsample adds a series of the histogram declared last: suffix is "_bucket", "_sum" or "_count".
func (p *prom) hsample(suffix string, v int64, labels ...string) {
	f := p.fams[len(p.fams)-1]
	f.samples = append(f.samples, promSample{name: f.name + suffix, value: v, labels: labels})
}

// hsum adds the sum of the histogram declared last, which is not a whole number.
func (p *prom) hsum(v float64) {
	f := p.fams[len(p.fams)-1]
	f.samples = append(f.samples, promSample{name: f.name + "_sum", fvalue: v, isFloat: true})
}

// text is the exposition format, version 0.0.4: each family with HELP and TYPE before its samples. Label values are escaped as the format asks.
func (p *prom) text() string {
	var b strings.Builder
	for _, f := range p.fams {
		b.WriteString("# HELP " + f.name + " " + f.help + "\n# TYPE " + f.name + " " + f.typ + "\n")
		for _, sm := range f.samples {
			b.WriteString(f.seriesName(sm))
			if len(sm.labels) > 0 {
				b.WriteByte('{')
				for i := 0; i+1 < len(sm.labels); i += 2 {
					if i > 0 {
						b.WriteByte(',')
					}
					b.WriteString(sm.labels[i] + `="` + promEscape(sm.labels[i+1]) + `"`)
				}
				b.WriteByte('}')
			}
			b.WriteString(" " + sm.number() + "\n")
		}
	}
	return b.String()
}

// otlp is the same metrics as an OTLP ExportMetricsServiceRequest in its JSON encoding (64-bit numbers as strings): a gauge for each gauge
// family, a cumulative monotonic sum for each counter family; the labels are the attributes of the points.
func (p *prom) otlp(host, version string, start, t time.Time) ([]byte, error) {
	kv := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	res := []any{kv("service.name", "osbc"), kv("host.name", host)}
	if version != "" {
		res = append(res, kv("service.version", version))
	}
	now := strconv.FormatInt(t.UnixNano(), 10)
	var metrics []any
	for _, f := range p.fams {
		// a family is one metric, except a histogram: its series (the buckets, the sum, the count) are cumulative sums of their own
		type group struct {
			name    string
			typ     string
			samples []promSample
		}
		var groups []*group
		for _, sm := range f.samples {
			name, typ := f.seriesName(sm), f.typ
			if f.typ == "histogram" {
				typ = "counter"
			}
			if len(groups) == 0 || groups[len(groups)-1].name != name {
				groups = append(groups, &group{name: name, typ: typ})
			}
			g := groups[len(groups)-1]
			g.samples = append(g.samples, sm)
		}
		for _, g := range groups { // a family with no point is not sent
			pts := make([]any, 0, len(g.samples))
			for _, sm := range g.samples {
				attrs := []any{}
				for i := 0; i+1 < len(sm.labels); i += 2 {
					attrs = append(attrs, kv(sm.labels[i], sm.labels[i+1]))
				}
				pt := map[string]any{"attributes": attrs, "timeUnixNano": now}
				if sm.isFloat {
					pt["asDouble"] = sm.fvalue
				} else {
					pt["asInt"] = strconv.FormatInt(sm.value, 10)
				}
				if g.typ == "counter" && f.ownStart {
					pt["startTimeUnixNano"] = strconv.FormatInt(start.UnixNano(), 10)
				}
				pts = append(pts, pt)
			}
			m := map[string]any{"name": g.name, "description": f.help}
			if g.typ == "counter" {
				m["sum"] = map[string]any{"aggregationTemporality": 2, "isMonotonic": true, "dataPoints": pts}
			} else {
				m["gauge"] = map[string]any{"dataPoints": pts}
			}
			metrics = append(metrics, m)
		}
	}
	return json.Marshal(map[string]any{"resourceMetrics": []any{map[string]any{
		"resource":     map[string]any{"attributes": res},
		"scopeMetrics": []any{map[string]any{"scope": map[string]any{"name": "osbc.metrics"}, "metrics": metrics}},
	}}})
}

// influx is the same metrics as line protocol: the metric's name is the measurement, its labels are tags, the number is the field "value".
func (p *prom) influx(host string, t time.Time) []byte {
	var out []byte
	for _, f := range p.fams {
		for _, sm := range f.samples {
			tags := [][2]string{{"host", host}}
			for i := 0; i+1 < len(sm.labels); i += 2 {
				tags = append(tags, [2]string{sm.labels[i], sm.labels[i+1]})
			}
			var v any = sm.value
			if sm.isFloat {
				v = sm.fvalue
			}
			out = append(out, alarm.InfluxLine(f.seriesName(sm), tags, []alarm.InfluxField{{Key: "value", Value: v}}, t)...)
			out = append(out, '\n')
		}
	}
	return out
}

func promEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// u2i is a counter as a number the format can carry: one beyond what an int64 holds (never in practice) is shown as the largest.
func u2i(v uint64) int64 {
	if v > 1<<63-1 {
		return 1<<63 - 1
	}
	return int64(v)
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// collectMetrics is the state of the SBC as the metrics of the exposition format. Only what the service knows is in it: a source that is not
// there (no engine, no published status, a table that could not be read) leaves its metrics out instead of showing zeros.
func (s *Server) collectMetrics(now time.Time) *prom {
	var p prom
	p.family("osbc_up", "gauge", "1 while the management service answers.")
	p.sample("osbc_up", 1)
	p.family("osbc_build_info", "gauge", "The version of the build.")
	p.sample("osbc_build_info", 1, "version", s.deps.Version)

	if s.deps.Alarms != nil {
		active := s.deps.Alarms.Active()
		sum := summarize(active)
		p.family("osbc_alarms_active", "gauge", "Active alarms by severity.")
		for _, sev := range []struct {
			name string
			n    int
		}{{"critical", sum.Critical}, {"major", sum.Major}, {"minor", sum.Minor}, {"warning", sum.Warning}, {"info", sum.Info}} {
			p.sample("osbc_alarms_active", int64(sev.n), "severity", sev.name)
		}
		p.family("osbc_alarms_unacknowledged", "gauge", "Active alarms nobody has acknowledged.")
		p.sample("osbc_alarms_unacknowledged", int64(sum.Unacknowledged))
		p.family("osbc_alarm_active", "gauge", "One series for each active alarm.")
		for _, a := range active {
			p.sample("osbc_alarm_active", 1, "id", a.ID, "key", a.Key, "severity", string(a.Severity))
		}
		p.family("osbc_alarm_events_pending", "gauge", "Alarm events kept for the delivery channels.")
		p.sample("osbc_alarm_events_pending", int64(s.deps.Alarms.PendingCount()))
		p.family("osbc_alarm_events_dropped_total", "counter", "Alarm events dropped because the queue was full (those the slowest channel lost).")
		p.own()
		p.sample("osbc_alarm_events_dropped_total", u2i(s.deps.Alarms.Dropped()))
		if rej := s.deps.Alarms.Rejected(); len(rej) > 0 {
			p.family("osbc_alarm_events_rejected_total", "counter", "Alarm events a channel skipped because its server refused them for good (400, 413 or 422, three times), since the service started.")
			p.own()
			chans := make([]string, 0, len(rej))
			for c := range rej {
				chans = append(chans, c)
			}
			sort.Strings(chans)
			for _, c := range chans {
				p.sample("osbc_alarm_events_rejected_total", u2i(rej[c]), "channel", c)
			}
		}
	}

	if s.deps.License != nil {
		l := s.deps.License()
		p.family("osbc_license_state", "gauge", "The state of the license (1 for the current state).")
		p.sample("osbc_license_state", 1, "state", l.State)
		p.family("osbc_license_sessions_max", "gauge", "Sessions the license allows (0 with unlimited sessions).")
		p.sample("osbc_license_sessions_max", int64(l.MaxSessions))
		p.family("osbc_license_sessions_unlimited", "gauge", "1 when the license allows unlimited sessions.")
		p.sample("osbc_license_sessions_unlimited", b2i(l.Unlimited))
		if !l.Expires.IsZero() {
			p.family("osbc_license_expires_timestamp_seconds", "gauge", "When the license expires, in seconds since the epoch.")
			p.sample("osbc_license_expires_timestamp_seconds", l.Expires.Unix())
		}
		if !l.GraceEnds.IsZero() {
			p.family("osbc_license_grace_ends_timestamp_seconds", "gauge", "When the grace period of the license ends, in seconds since the epoch.")
			p.sample("osbc_license_grace_ends_timestamp_seconds", l.GraceEnds.Unix())
		}
	}

	if s.deps.AuditForward != nil {
		f := s.deps.AuditForward()
		p.family("osbc_audit_forward_acked", "gauge", "The newest audit record sent to the collector.")
		p.sample("osbc_audit_forward_acked", u2i(f.Acked))
		p.family("osbc_audit_forward_head", "gauge", "The newest audit record.")
		p.sample("osbc_audit_forward_head", u2i(f.Head))
		p.family("osbc_audit_forward_connected", "gauge", "1 while the connection to the collector is up.")
		p.sample("osbc_audit_forward_connected", b2i(f.Connected))
		p.family("osbc_audit_forward_failing", "gauge", "1 while forwarding the audit log fails.")
		p.sample("osbc_audit_forward_failing", b2i(f.Error != ""))
	}

	if s.deps.Signalling != nil {
		st, err := s.deps.Signalling()
		p.family("osbc_signalling_status_available", "gauge", "1 while the state published for the signalling service and the media relay is current.")
		p.sample("osbc_signalling_status_available", b2i(err == nil))
		if err == nil {
			p.family("osbc_signalling_status_age_seconds", "gauge", "The age of the published state.")
			age := int64(now.Sub(st.Time) / time.Second)
			if age < 0 {
				age = 0
			}
			p.sample("osbc_signalling_status_age_seconds", age)
			p.family("osbc_signalling_up", "gauge", "1 while the signalling service runs.")
			p.sample("osbc_signalling_up", b2i(st.Kamailio.Present && st.Kamailio.Active))
			p.family("osbc_signalling_restarts_total", "counter", "Restarts of the signalling service that systemd made.")
			p.sample("osbc_signalling_restarts_total", int64(st.Kamailio.Restarts))
			if st.Relay.Present {
				p.family("osbc_media_relay_up", "gauge", "1 while the media relay of this host runs.")
				p.sample("osbc_media_relay_up", b2i(st.Relay.Active))
			}
			p.family("osbc_signalling_counters_available", "gauge", "1 while the counters of the signalling service could be read.")
			p.sample("osbc_signalling_counters_available", b2i(st.CountersOK))
			if st.Dialogs != nil && st.Dialogs.Count >= 0 && now.Sub(st.Dialogs.Time) <= sigstatus.MaxDialogsAge {
				p.family("osbc_calls_up", "gauge", "Calls that are up, from the last listing of the dialogs (left out when that listing is old).")
				p.sample("osbc_calls_up", int64(st.Dialogs.Count))
			}
			if st.Maintenance != nil {
				p.family("osbc_signalling_quiesced", "gauge", "1 while the signalling service refuses new calls (a quiesce), 0 while it takes them.")
				p.sample("osbc_signalling_quiesced", b2i(*st.Maintenance != 0))
			}
			if st.Shmem != nil {
				p.family("osbc_signalling_memory_used_percent", "gauge", "The share of the signalling service's shared memory in use (at 100 calls fail).")
				p.sample("osbc_signalling_memory_used_percent", int64(st.Shmem.Percent))
			}
			if st.Ports != nil {
				p.family("osbc_media_relay_ports_used_percent", "gauge", "The share of the media relay's ports that are bound.")
				p.sample("osbc_media_relay_ports_used_percent", int64(st.Ports.Percent))
			}
			if m := st.Media; m != nil {
				p.family("osbc_media_source_unexpected_total", "counter", "Calls in which audio came from another source than the side is held to (media_source), or from more than one with a relay that lists sources; restarts from zero with the host.")
				p.sample("osbc_media_source_unexpected_total", m.Unexpected.Total)
				p.family("osbc_media_source_changed_total", "counter", "Calls whose far media address changed although nothing was signalled; restarts from zero with the host.")
				p.sample("osbc_media_source_changed_total", m.Changed.Total)
				p.family("osbc_media_source_watch_incomplete", "gauge", "1 when the last look at the sources of media did not judge every call (no time left, or too many calls in doubt), 0 when it did.")
				p.sample("osbc_media_source_watch_incomplete", b2i(m.Incomplete))
			}
			if st.CountersOK {
				p.family("osbc_signalling_events_total", "counter", "Counters of the signalling service (refused calls and the like), by kind; they restart from zero with the service.")
				p.read(st.Time)
				kinds := make([]string, 0, len(st.Counters))
				for k := range st.Counters {
					if isCaptureCounter(k) || k == callAttempts {
						continue
					}
					kinds = append(kinds, k)
				}
				sort.Strings(kinds)
				for _, k := range kinds {
					p.sample("osbc_signalling_events_total", st.Counters[k], "kind", k)
				}
			}
			if n, ok := st.Counters[callAttempts]; ok && st.CountersOK {
				p.family("osbc_call_attempts_total", "counter", "New calls from trunks and allowed sources, the refused ones too, retransmissions not; it restarts from zero with the signalling service.")
				p.read(st.Time)
				p.sample("osbc_call_attempts_total", n)
			}
			if st.CountersOK {
				captureMetrics(&p, st.Counters)
			}
			lostMetrics(&p, st.Lost)
			if st.TLSKnown && s.deps.TLSTrunks != nil {
				p.family("osbc_tls_trunk_addresses_verified", "gauge", "Addresses of a TLS trunk that showed a certificate naming the trunk.")
				n := map[string]int64{}
				for _, k := range st.TLSOK {
					name, _, _ := strings.Cut(k, "|")
					n[name]++
				}
				trunks := append([]string(nil), s.deps.TLSTrunks()...)
				sort.Strings(trunks)
				for _, t := range trunks {
					p.sample("osbc_tls_trunk_addresses_verified", n[t], "trunk", t)
				}
			}
		}
	}
	s.haMetrics(&p)
	s.i3Metrics(&p)
	s.msrpMetrics(&p)
	s.snmpMetrics(&p)
	return &p
}

// haMetrics adds the place of this node in its pair, for a node that is in one: what the HA service has not said is left out, not shown as a zero.
func (s *Server) haMetrics(p *prom) {
	if s.deps.HAInfo == nil {
		return
	}
	info := s.deps.HAInfo()
	if !info.Configured || (info.Role != "active" && info.Role != "standby") {
		return
	}
	p.family("osbc_ha_active", "gauge", "1 while this node is the active node of its pair, 0 while it is the standby.")
	p.sample("osbc_ha_active", b2i(info.Role == "active"))
	p.family("osbc_ha_term", "gauge", "The term this node has in its pair (it grows with each change of the active node).")
	p.sample("osbc_ha_term", u2i(info.Term))
	if info.Pair != nil && info.Pair.Media != nil {
		m := info.Pair.Media
		p.family("osbc_ha_media_compared", "gauge", "1 while the media sessions of the two nodes are compared, 0 when it is not known whether the standby has the media of every call.")
		p.sample("osbc_ha_media_compared", b2i(m.State != ha.MediaNotCompared))
		if m.State != ha.MediaNotCompared {
			p.family("osbc_ha_media_missing_calls", "gauge", "Calls that are up whose media the standby does not have: they would have no audio after a takeover.")
			p.sample("osbc_ha_media_missing_calls", int64(m.Missing))
		}
	}
	if info.Pair != nil && len(info.Pair.Peer.Paths) > 0 {
		p.family("osbc_ha_peer_path_up", "gauge", "1 while heartbeats of the peer arrive on the path (link: the HA link, second: the management network).")
		for _, pp := range info.Pair.Peer.Paths {
			p.sample("osbc_ha_peer_path_up", b2i(pp.Up), "path", pp.Name)
		}
	}
}

// lostMetrics adds the metrics of the LoST sidecar from its block of the status: only on a host that has one, and only what was read. The outcome is
// a label of a closed list (a name that is not in it is "other"): nothing of a call, a location or a URI is a label.
func lostMetrics(p *prom, l *sigstatus.LostInfo) {
	if l == nil || !l.Configured {
		return
	}
	p.family("osbc_lost_up", "gauge", "1 while the LoST sidecar answers its health check.")
	p.sample("osbc_lost_up", b2i(l.Up))
	if !l.MetricsOK {
		return
	}
	p.family("osbc_lost_servers", "gauge", "LoST servers configured.")
	p.sample("osbc_lost_servers", int64(l.Servers))
	p.family("osbc_lost_servers_unavailable", "gauge", "LoST servers that calls are passing by (their circuit is open, or they are too slow).")
	p.sample("osbc_lost_servers_unavailable", int64(l.Unavailable))
	p.family("osbc_lost_requests_total", "counter", "Requests the LoST sidecar answered, by outcome; they restart from zero with the sidecar.")
	outcomes := map[string]int64{}
	for o, n := range l.Outcomes {
		o = sigstatus.LostOutcome(o)
		outcomes[o] += n
	}
	names := make([]string, 0, len(outcomes))
	for o := range outcomes {
		names = append(names, o)
	}
	sort.Strings(names)
	for _, o := range names {
		p.sample("osbc_lost_requests_total", outcomes[o], "outcome", o)
	}
	if h := l.Latency; h != nil {
		p.family("osbc_lost_request_duration_seconds", "histogram", "The time the LoST sidecar took to answer a request.")
		for _, b := range h.Buckets {
			p.hsample("_bucket", b.Count, "le", strconv.FormatFloat(b.Le, 'g', -1, 64))
		}
		p.hsample("_bucket", h.Count, "le", "+Inf")
		p.hsum(h.Sum)
		p.hsample("_count", h.Count)
	}
}
