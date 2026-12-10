// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The real SBC image and the real sidecar against the lab's LoST simulator (tftsr-callgen, docs/lost-simulator.md): plain HTTP, no authentication, the
// answers are the simulator's own. The test reads them from the simulator's log and reports them; the trunks' lost_uris below are the URIs that the
// simulator's built-in Buchanan County areas answer (a change of those areas is a change of this table, and the test then says what the simulator
// answered). The simulator is shared: each call carries Call and Incident IDs of its own and the log is read by them, never cleared.
//
// Opt-in: it runs only with OSBC_LOST_LAB=on (the lab's 172.0.0.0/16 is publicly routable address space, so off the lab the default must not send queries to
// an outside host). It is skipped when the simulator's health URL does not answer or its body does not say {"service":"LoST Simulator"}, before any query is
// sent. OSBC_LOST_LAB_URL names another simulator (its /lost URL).

const labDefaultURL = "http://172.0.0.92:3100/lost"

const (
	labIndependence = "sip:911@psap.independence-civic.example.org"
	labJesup        = "sip:911@psap.jesup-civic.example.org"
	labCounty       = "sip:911@psap-poly.buchanan-ia.example.org"
)

// labIsSimulator is true for the health answer of the call generator's LoST simulator.
func labIsSimulator(body []byte) bool {
	var h struct {
		Service string `json:"service"`
	}
	return json.Unmarshal(body, &h) == nil && h.Service == "LoST Simulator"
}

func labURL(t *testing.T) string {
	t.Helper()
	if os.Getenv("OSBC_LOST_LAB") != "on" {
		t.Skip("the lab LoST simulator is not used: set OSBC_LOST_LAB=on on the lab network to run this test")
	}
	u := labDefaultURL
	if v := os.Getenv("OSBC_LOST_LAB_URL"); v != "" {
		u = v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"/health", nil) //nolint:gosec // the lab simulator's address, from the environment of a test
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // the lab simulator's address, from the environment of a test
	if err != nil {
		t.Skipf("the lab LoST simulator does not answer at %s/health (%v): reach the lab", u, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !labIsSimulator(body) {
		t.Skipf("%s/health answered %d and is not the LoST simulator (want {\"service\":\"LoST Simulator\"}): no query is sent", u, resp.StatusCode)
	}
	return u
}

// labLog is the simulator's log, newest first.
type labEvent struct {
	Type      string `json:"type"`
	Direction string `json:"direction"`
	QueryID   string `json:"queryId"`
	ResponseI string `json:"responseId"`
	Query     string `json:"queryAdapter"`
	Response  string `json:"responseAdapter"`
	CallID    string `json:"callId"`
	Incident  string `json:"incidentId"`
}

func labLog(t *testing.T, lostURL string) []labEvent {
	t.Helper()
	base := strings.TrimSuffix(lostURL, "/lost")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/lost-simulator/log?limit=500", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // the lab simulator
	if err != nil {
		t.Fatalf("reading the simulator's log: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Events []labEvent `json:"events"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("the simulator's log: %v", err)
	}
	return out.Events
}

var labURIRe = regexp.MustCompile(`<uri>([^<]*)</uri>`)

// labQueries are the queries the simulator received for a Call ID, and what it answered to each (the URIs, or the error element).
func labQueries(t *testing.T, lostURL, callID string) (queries []labEvent, answers [][]string) {
	t.Helper()
	events := labLog(t, lostURL)
	for _, e := range events {
		if e.Type != "LostQueryLogEvent" || !strings.Contains(e.CallID, ":"+callID+":") { // the log holds the whole URN
			continue
		}
		queries = append(queries, e)
		var got []string
		for _, r := range events {
			if r.Type == "LostResponseLogEvent" && r.ResponseI == e.QueryID {
				for _, m := range labURIRe.FindAllStringSubmatch(r.Response, -1) {
					got = append(got, m[1])
				}
				if got == nil {
					got = []string{"(no mapping) " + regexp.MustCompile(`<(\w+) message=`).FindString(r.Response)}
				}
			}
		}
		answers = append(answers, got)
	}
	return queries, answers
}

// labConfig is four trunks on the probe's address: carrier-a (the default), and three PSAPs named by the URIs the simulator answers.
func labConfig(lostURL string) func(*config.Config) {
	return func(c *config.Config) {
		lostLive(16)(c)
		ip := c.Listen.Address
		c.Trunks = []config.Trunk{
			{Name: "carrier-a", Host: ip, Port: 5080, Transport: "udp"},
			{Name: "psap-b", Host: ip, Port: 5081, Transport: "udp", LoSTURIs: []string{labIndependence}},
			{Name: "psap-r", Host: ip, Port: 5082, Transport: "udp", LoSTURIs: []string{labJesup}, EmergencyRequestURI: config.EmergencyURIRewrite},
			{Name: "psap-c", Host: ip, Port: 5084, Transport: "udp", LoSTURIs: []string{labCounty}},
		}
		c.LoST = &config.LoST{Servers: []string{lostURL}, InsecureHTTP: true, DefaultTrunk: "carrier-a", Workers: 16}
	}
}

// startLab starts the SBC with the real sidecar and no fake server: the sidecar asks the lab simulator.
func startLab(t *testing.T, lostURL string, dockerArgs ...string) *sbc {
	t.Helper()
	s := newSBCWith(t, dockerArgs...)
	ent := nenaLicense()
	ent.Features = append(ent.Features, license.FeatureLoST)
	s.ent = &ent
	s.boot(labConfig(lostURL), nil, nil)
	s.detach("osbc-lost", "/usr/sbin/osbc-lost run -config /work/osbc-lost.json")
	s.waitPort("127.0.0.1", 8095)
	return s
}

// outcomes are the sidecar's counters, read as the signalling status does (the alarms are decided from them).
func (s *sbc) lostOutcomes() map[string]int64 {
	s.t.Helper()
	out, err := s.exec("curl", "-s", "-m", "3", "http://127.0.0.1:8096/metrics")
	if err != nil {
		s.t.Fatalf("the sidecar's metrics: %v\n%s", err, out)
	}
	m, err := sigstatus.ParseLostMetrics([]byte(out))
	if err != nil {
		s.t.Fatalf("the sidecar's metrics: %v\n%s", err, out)
	}
	return m.Outcomes
}

func TestLoSTLabRoutesCallsByTheSimulatorsAnswer(t *testing.T) {
	lostURL := labURL(t)
	s := startLab(t, lostURL)
	reached := map[string]string{}
	for _, c := range []struct{ loc, trunk, answer string }{
		{"civic-independence", "psap-b", labIndependence},
		{"civic-jesup", "psap-r", labJesup},
		{"geo-point", "psap-c", labCounty},
		{"geo-circle", "psap-c", labCounty},
	} {
		got := s.probe("lost-call:urn:lab=" + c.loc)
		wantCall(t, c.loc, got, c.trunk)
		reached[c.loc] = field(got, "trunk")
		callID := field(got, "callid")
		if callID == "" {
			t.Fatalf("%s: no Call ID in %q", c.loc, got)
		}
		queries, answers := labQueries(t, lostURL, callID)
		// exactly one query for the call, carrying the Call and Incident IDs of the INVITE
		if len(queries) != 1 {
			t.Errorf("%s: the simulator received %d queries for %s, want 1", c.loc, len(queries), callID)
			continue
		}
		if q := queries[0]; !strings.Contains(q.Query, "emergencyCallIncidentId") || !strings.Contains(q.Incident, ":inc"+strings.TrimPrefix(callID, "cid")+":") {
			t.Errorf("%s: the query does not carry the Call and Incident IDs: callId=%q incidentId=%q\n%s", c.loc, q.CallID, q.Incident, q.Query)
		}
		t.Logf("%s: the simulator answered %v -> trunk %s (Request-URI %s)", c.loc, answers[0], field(got, "trunk"), field(got, "ruri"))
		if len(answers[0]) == 0 || answers[0][0] != c.answer {
			t.Errorf("%s: the simulator answered %v, this test's trunks expect %s first", c.loc, answers[0], c.answer)
		}
		if c.trunk == "psap-r" && field(got, "ruri") != "sip:911@"+s.ip+":5082" {
			t.Errorf("rewrite: %q", got)
		}
		if c.trunk != "psap-r" && field(got, "ruri") != "urn:service:sos" {
			t.Errorf("keep: %q", got)
		}
	}
	if reached["civic-independence"] == reached["civic-jesup"] {
		t.Errorf("two jurisdictions reached the same trunk %s", reached["civic-jesup"])
	}
	// the same location again is answered from the cache: the simulator is not asked (its answer expires in an hour)
	got := s.probe("lost-call:urn:lab=civic-independence")
	wantCall(t, "cached", got, "psap-b")
	if q, _ := labQueries(t, lostURL, field(got, "callid")); len(q) != 0 {
		t.Errorf("a location that was answered less than a minute ago was asked again (%d queries)", len(q))
	}
	if o := s.lostOutcomes(); o["unmapped-uri"] != 0 {
		t.Errorf("unmapped-uri = %d with every URI mapped", o["unmapped-uri"])
	}
}

// A mapping none of whose URIs is a trunk's goes to the default trunk and raises lost.unmapped_uri (the alarm is decided from this counter of the sidecar, see
// internal/api/alarmlost_test.go); an answer that is not a mapping (notFound) goes there too, as another outcome.
func TestLoSTLabUnmappedAndNotFoundGoToTheDefaultTrunk(t *testing.T) {
	lostURL := labURL(t)
	s := startLab(t, lostURL)
	got := s.probe("lost-call:urn:lab=civic-winthrop")
	wantCall(t, "an unmapped URI", got, "carrier-a")
	queries, answers := labQueries(t, lostURL, field(got, "callid"))
	if len(queries) != 1 {
		t.Fatalf("the simulator received %d queries, want 1", len(queries))
	}
	t.Logf("civic-winthrop: the simulator answered %v -> trunk carrier-a", answers[0])
	if o := s.lostOutcomes(); o["unmapped-uri"] != 1 {
		t.Errorf("unmapped-uri = %d, want 1 (outcomes %v)", o["unmapped-uri"], o)
	}
	got = s.probe("lost-call:urn:lab=geo-lamont")
	wantCall(t, "a location with no service", got, "carrier-a")
	_, answers = labQueries(t, lostURL, field(got, "callid"))
	t.Logf("geo-lamont: the simulator answered %v; sidecar outcomes %v", answers, s.lostOutcomes())
}

// With the simulator's address blackholed (a route in the container's own network only) the call goes to the default trunk within the sidecar's bounds,
// and the sidecar counts it as a failure to answer (lost.default_routing / lost.unreachable).
func TestLoSTLabBlackholedSimulatorGoesToTheDefaultTrunk(t *testing.T) {
	lostURL := labURL(t)
	s := startLab(t, lostURL, "--cap-add", "NET_ADMIN")
	host := regexp.MustCompile(`//([^:/]+)`).FindStringSubmatch(lostURL)[1]
	if out, err := s.exec("ip", "route", "add", "blackhole", host); err != nil {
		t.Fatalf("blackholing %s: %v\n%s", host, err, out)
	}
	got := s.probe("lost-call:urn:lab=civic-jesup")
	wantCall(t, "a blackholed simulator", got, "carrier-a")
	if ms := number(t, got, "ms"); ms > 2500 {
		t.Errorf("the call waited %d ms", ms)
	}
	o := s.lostOutcomes()
	t.Logf("blackholed: %s; sidecar outcomes %v", got, o)
	if o["timeout"]+o["unreachable"]+o["server-error"] == 0 {
		t.Errorf("no failure was counted: %v", o)
	}
	if q, _ := labQueries(t, lostURL, field(got, "callid")); len(q) != 0 {
		t.Errorf("the simulator got %d queries through a blackhole", len(q))
	}
}
