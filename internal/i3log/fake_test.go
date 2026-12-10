// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
)

// fakeService models the Logging Service the way the call generator's simulator reads NENA-STA-010.3f 4.12.3.1.2 and 5.10: a flat JWS, strict
// base64url, one alg in the protected header that the service's requiredAlgorithms names, an Ed448 signature checked against the signer certificate
// of x5c, the always-required fields, the conditional ones by event type, and the status codes 201, 434, 438, 460 and 461. Its rules are written out
// here on purpose and do not use this package's own checks.
type fakeService struct {
	mu         sync.Mutex
	algs       []string
	trusted    map[string]bool // thumbprints; empty: any verifying signer
	maxEvent   int
	status     int // when not 0, answered to every POST
	hang       bool
	redirectTo string
	body       string // answer body override
	vStatus    int    // Versions: status
	vBody      string // Versions: body

	posts, versions atomic.Int32
	received        []map[string]any
	lastHeader      http.Header
	srv             *httptest.Server
}

var conditional = map[string][3]bool{ // call+incident, callIdSIP, ipAddressPort
	"CallStartLogEvent": {true, true, false}, "CallEndLogEvent": {true, true, false}, "CallSignalingMessageLogEvent": {true, true, true},
	"LostQueryLogEvent": {true, false, true}, "LostResponseLogEvent": {true, false, true}, "LocationQueryLogEvent": {true, false, true},
	"LocationResponseLogEvent": {true, false, true}, "RouteLogEvent": {true, false, false}, "MediaStartLogEvent": {true, false, false},
	"MediaEndLogEvent": {true, false, false},
}

func newFake(t *testing.T, tls bool, algs ...string) *fakeService {
	t.Helper()
	f := &fakeService{algs: algs, maxEvent: 512 << 10}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /Logging/v1/Versions", f.handleVersions)
	mux.HandleFunc("POST /Logging/v1/LogEvents", f.handlePost)
	if tls {
		f.srv = httptest.NewUnstartedServer(mux)
	} else {
		f.srv = httptest.NewUnstartedServer(mux)
	}
	return f
}

func (f *fakeService) start(tls bool) *fakeService {
	if tls {
		f.srv.StartTLS()
	} else {
		f.srv.Start()
	}
	return f
}

func (f *fakeService) base() string { return f.srv.URL + "/Logging/v1" }

func (f *fakeService) setAlgs(a ...string) { f.mu.Lock(); f.algs = a; f.mu.Unlock() }
func (f *fakeService) set(fn func()) {
	f.mu.Lock()
	fn()
	f.mu.Unlock()
}

func (f *fakeService) handleVersions(w http.ResponseWriter, r *http.Request) {
	f.versions.Add(1)
	f.mu.Lock()
	algs, status, body := f.algs, f.vStatus, f.vBody
	f.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if body != "" {
		_, _ = io.WriteString(w, body)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"fingerprint": "fake", "versions": []map[string]any{{"major": 1, "minor": 2, "vendor": "fake",
		"serviceInfo": map[string]any{"requiredAlgorithms": algs}}}})
}

func nena(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "reason": "SECRET-SERVER-TEXT"})
}

func (f *fakeService) handlePost(w http.ResponseWriter, r *http.Request) {
	f.posts.Add(1)
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	f.mu.Lock()
	algs, status, hang, redir, override, maxEvent := f.algs, f.status, f.hang, f.redirectTo, f.body, f.maxEvent
	f.lastHeader = r.Header.Clone()
	f.mu.Unlock()
	if hang {
		<-r.Context().Done()
		return
	}
	if redir != "" {
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}
	if status != 0 {
		if status == 503 || status == 429 {
			w.Header().Set("Retry-After", "7")
		}
		nena(w, status)
		return
	}
	if override != "" {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, override)
		return
	}
	if code, ev := f.judge(body, algs, maxEvent); code != 201 {
		nena(w, code)
		return
	} else {
		f.mu.Lock()
		f.received = append(f.received, ev)
		f.mu.Unlock()
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"logEventId": fmt.Sprintf("urn:emergency:uid:logid:%032x:fake.example", f.posts.Load())})
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(s) }

func (f *fakeService) judge(body []byte, algs []string, maxEvent int) (int, map[string]any) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var j map[string]*string
	if dec.Decode(&j) != nil || len(j) != 3 || j["protected"] == nil || j["payload"] == nil || j["signature"] == nil {
		return 460, nil
	}
	hb, err := b64(*j["protected"])
	if err != nil {
		return 460, nil
	}
	var hdr map[string]json.RawMessage
	var alg string
	if json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(hdr["alg"], &alg) != nil {
		return 460, nil
	}
	if !contains(algs, alg) {
		return 438, nil
	}
	switch alg {
	case "none":
		if *j["signature"] != "" || len(hdr) != 1 {
			return 460, nil
		}
	case "EdDSA":
		var x5c []string
		var thumb string
		if json.Unmarshal(hdr["x5c"], &x5c) != nil || len(x5c) == 0 || len(x5c) > 10 {
			return 434, nil
		}
		der, err := base64.StdEncoding.DecodeString(x5c[0])
		if err != nil {
			return 434, nil
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return 434, nil
		}
		pub, ok := leafKey(c)
		if !ok {
			return 434, nil
		}
		if json.Unmarshal(hdr["x5t#256"], &thumb) != nil || thumb != thumbOfDER(der) {
			return 434, nil
		}
		f.mu.Lock()
		trusted := f.trusted
		f.mu.Unlock()
		if len(trusted) > 0 && !trusted[thumb] {
			return 434, nil
		}
		sig, err := b64(*j["signature"])
		if err != nil || !ed448.Verify(pub, []byte(*j["protected"]+"."+*j["payload"]), sig, "") {
			return 434, nil
		}
	}
	raw, err := b64(*j["payload"])
	if err != nil {
		return 460, nil
	}
	if len(raw) > maxEvent {
		return 461, nil
	}
	var ev map[string]any
	if json.Unmarshal(raw, &ev) != nil || ev == nil {
		return 460, nil
	}
	str := func(k string) string { s, _ := ev[k].(string); return s }
	rule, known := conditional[str("logEventType")]
	if !known {
		return 460, nil
	}
	if _, err := time.Parse(time.RFC3339, str("timestamp")); err != nil || !strings.ContainsAny(str("timestamp")[10:], "+-Z") {
		return 460, nil
	}
	need := []string{"elementId", "agencyId"}
	if rule[0] {
		need = append(need, "callId", "incidentId")
	}
	if rule[1] {
		need = append(need, "callIdSIP")
	}
	if rule[2] {
		need = append(need, "ipAddressPort")
	}
	for _, k := range need {
		if str(k) == "" {
			return 460, nil
		}
	}
	return 201, ev
}

func (f *fakeService) events() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.received...)
}
