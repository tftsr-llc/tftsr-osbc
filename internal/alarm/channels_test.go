// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writePEM(t *testing.T, dir, name string, srv *httptest.Server) string {
	t.Helper()
	return writeFile(t, dir, name, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
}

type hook struct {
	mu   sync.Mutex
	got  []map[string]any
	sigs []string
	auth []string
	body [][]byte
	code int
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	h.mu.Lock()
	defer h.mu.Unlock()
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	h.got, h.body = append(h.got, m), append(h.body, b)
	h.sigs, h.auth = append(h.sigs, r.Header.Get("X-OSBC-Signature")), append(h.auth, r.Header.Get("Authorization"))
	if h.code != 0 {
		w.WriteHeader(h.code)
		return
	}
	w.WriteHeader(204)
}

func TestAWebhookGetsTheEventAsSignedJSONOverTLS(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	dir := t.TempDir()
	ca := writePEM(t, dir, "ca.pem", srv)
	secret := writeFile(t, dir, "secret", "s3cret\n")
	bearer := writeFile(t, dir, "bearer", "tok-123\n")
	w, err := NewWebhook(WebhookConfig{URL: srv.URL + "/alarms", CAFile: ca, SecretFile: secret, BearerFile: bearer, Hostname: "sbc one"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.got) != 1 {
		t.Fatalf("%d posts", len(h.got))
	}
	m := h.got[0]
	al, _ := m["alarm"].(map[string]any)
	if m["version"] != float64(1) || m["kind"] != "raised" || m["host"] != "sbc one" || al["id"] != "license.grace" || al["severity"] != "critical" {
		t.Errorf("%v", m)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(h.body[0])
	if h.sigs[0] != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("signature %q", h.sigs[0])
	}
	if h.auth[0] != "Bearer tok-123" {
		t.Errorf("authorization %q", h.auth[0])
	}
}

func TestAWebhookRefusesWhatCouldWeakenIt(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]WebhookConfig{
		"plain http":         {URL: "http://hooks.example.com/a"},
		"no host":            {URL: "https:///a"},
		"credentials in url": {URL: "https://user:" + "x@hooks.example.com/a"},
		"not a url":          {URL: "::"},
		"a fragment":         {URL: "https://hooks.example.com/a#x"},
		"a missing CA":       {URL: "https://hooks.example.com/a", CAFile: filepath.Join(dir, "none")},
		"a secret others read": {URL: "https://hooks.example.com/a", SecretFile: func() string {
			p := writeFile(t, dir, "open", "x")
			_ = os.Chmod(p, 0o644) //nolint:gosec // the test makes a readable file on purpose
			return p
		}()},
		"an empty secret": {URL: "https://hooks.example.com/a", SecretFile: writeFile(t, dir, "empty", "\n")},
	}
	for name, cfg := range bad {
		if _, err := NewWebhook(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestAWebhookThatAnswersWithAnErrorOrARedirectIsNotDelivered(t *testing.T) {
	h := &hook{code: 500}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	dir := t.TempDir()
	w, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: writePEM(t, dir, "ca.pem", srv)})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Send(context.Background(), sampleEvent()); err == nil {
		t.Error("a 500 was taken for a delivery")
	}
	h.mu.Lock()
	h.code = 302
	h.mu.Unlock()
	if err := w.Send(context.Background(), sampleEvent()); err == nil {
		t.Error("a redirect was taken for a delivery")
	}
	h.mu.Lock()
	h.code = 200
	h.mu.Unlock()
	if err := w.Send(context.Background(), sampleEvent()); err != nil {
		t.Errorf("a 200: %v", err)
	}
	// a server whose certificate the CA file does not vouch for is not talked to
	wrong, _, _ := selfSigned(t, t.TempDir())
	other, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: wrong})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Send(context.Background(), sampleEvent()); err == nil {
		t.Error("an unknown server was trusted")
	}
}

func TestAChannelCarriesOnlyTheAlarmsAtItsSeverityOrAbove(t *testing.T) {
	rec := &recSink{}
	f := &filtered{inner: rec, min: Major}
	for _, sev := range []Severity{Info, Warning, Minor, Major, Critical} {
		ev := sampleEvent()
		ev.Alarm.Severity = sev
		if err := f.Send(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	if len(rec.got) != 2 || rec.got[0].Alarm.Severity != Major || rec.got[1].Alarm.Severity != Critical {
		t.Errorf("%+v", rec.got)
	}
}

func TestTheChannelsFileIsReadStrictly(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewTLSServer(&hook{})
	defer srv.Close()
	ca := writePEM(t, dir, "ca.pem", srv)
	good := `{"channels":[{"name":"ops","type":"webhook","url":"` + srv.URL + `","ca_file":"` + ca + `","min_severity":"major"},{"name":"siem","type":"syslog","addr":"collector.example.com:6514","ca_file":"` + ca + `"}]}`
	chans, err := LoadChannels(writeFile(t, dir, "good.json", good), "sbc1", "v", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(chans) != 2 || chans[0].Name != "ops" || chans[1].Name != "siem" {
		t.Fatalf("%+v", chans)
	}
	for name, body := range map[string]string{
		"unknown field":             `{"channels":[{"name":"a","type":"syslog","addr":"h:1","bogus":1}]}`,
		"unknown type":              `{"channels":[{"name":"a","type":"carrier-pigeon"}]}`,
		"bad name":                  `{"channels":[{"name":"A b","type":"syslog","addr":"h:1"}]}`,
		"a name twice":              `{"channels":[{"name":"a","type":"syslog","addr":"h:1"},{"name":"a","type":"syslog","addr":"h:2"}]}`,
		"a bad severity":            `{"channels":[{"name":"a","type":"syslog","addr":"h:1","min_severity":"loud"}]}`,
		"a webhook field on syslog": `{"channels":[{"name":"a","type":"syslog","addr":"h:1","url":"https://x"}]}`,
		"a syslog field on webhook": `{"channels":[{"name":"a","type":"webhook","url":"https://x/","addr":"h:1"}]}`,
		"trailing data":             good + `{}`,
		"too many":                  `{"channels":[` + strings.Repeat(`{"name":"a","type":"syslog","addr":"h:1"},`, 20) + `{"name":"z","type":"syslog","addr":"h:1"}]}`,
	} {
		if _, err := LoadChannels(writeFile(t, dir, "x.json", body), "sbc1", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// no file is no channels; a file others can read is refused
	if c, err := LoadChannels(filepath.Join(dir, "absent.json"), "h", "v", t.TempDir()); err != nil || len(c) != 0 {
		t.Errorf("absent: %v %v", c, err)
	}
	p := writeFile(t, dir, "open.json", good)
	_ = os.Chmod(p, 0o666) //nolint:gosec // the test makes a writable file on purpose
	if _, err := LoadChannels(p, "h", "v", t.TempDir()); err == nil {
		t.Error("a file others can write was accepted")
	}
}

func TestTheFilesAChannelReadsAreCheckedLikeTheStateFile(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewTLSServer(&hook{})
	defer srv.Close()
	ca := writePEM(t, dir, "ca.pem", srv)
	if err := os.Chmod(ca, 0o664); err != nil { //nolint:gosec // the test makes a group-writable file on purpose
		t.Fatal(err)
	}
	if _, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: ca}); err == nil {
		t.Error("a CA file that the group can write was accepted")
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(writePEM(t, dir, "real.pem", srv), link); err == nil {
		if _, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: link}); err == nil {
			t.Error("a CA file that is a link was followed")
		}
	}
	for name, tok := range map[string]string{"a space": "a b", "a tab": "a\tb", "a newline inside": "a\nb", "a quote": `a"b`, "a colon": "a:b", "empty": ""} {
		if _, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: writePEM(t, dir, "ca2.pem", srv), BearerFile: writeFile(t, dir, "tok-"+strings.ReplaceAll(name, " ", "_"), tok)}); err == nil {
			t.Errorf("a token with %s was accepted", name)
		}
	}
	if _, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: writePEM(t, dir, "ca3.pem", srv), BearerFile: writeFile(t, dir, "good-tok", "abc.DEF-123_~+/==\n")}); err != nil {
		t.Errorf("a token68 token: %v", err)
	}
}

// What went wrong when a URL is refused or a post fails is shown and stored: neither may carry the URL, which may hold a token.
func TestNoErrorCarriesTheURLOfAWebhook(t *testing.T) {
	const secret = "tok3n-in-the-query"
	if _, err := NewWebhook(WebhookConfig{URL: "http://hooks.example.com/x?t=" + secret}); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a refused URL is shown: %v", err)
	}
	dir := t.TempDir()
	srv := httptest.NewTLSServer(&hook{})
	ca := writePEM(t, dir, "ca.pem", srv)
	url := srv.URL + "/x?t=" + secret
	srv.Close() // nobody answers
	w, err := NewWebhook(WebhookConfig{URL: url, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Send(context.Background(), sampleEvent()); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a failed post shows the URL: %v", err)
	}
}

// Several channels deliver at once on one engine, each at its own pace; one that is dead does not hold up the other, and the race detector
// sees the engine's locking.
func TestChannelsDeliverAtTheSameTimeEachAtItsOwnPace(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("fast", "dead")
	fast, dead := &recSink{}, &recSink{fail: true}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for name, s := range map[string]Sink{"fast": fast, "dead": dead} {
		wg.Add(1)
		go func() { defer wg.Done(); Run(ctx, e, s, name, 10*time.Millisecond) }()
	}
	for i := 0; i < 20; i++ {
		_ = e.Raise("trunk.tls", "k"+strings.Repeat("x", i), "")
	}
	// until the working channel has taken everything, the dead channel's own failure alarm included (it is one more event for every channel)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if len(e.PendingFor("fast")) == 0 && hasActive(e, "alarm.delivery.failing", "dead") && len(e.PendingFor("dead")) >= 21 {
			fast.mu.Lock()
			n := len(fast.got)
			fast.mu.Unlock()
			if n >= 21 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	fast.mu.Lock()
	defer fast.mu.Unlock()
	if len(fast.got) < 21 {
		t.Fatalf("the working channel got %d of 21 events", len(fast.got))
	}
	if len(e.PendingFor("fast")) != 0 || len(e.PendingFor("dead")) < 21 {
		t.Errorf("fast has %d left, dead %d", len(e.PendingFor("fast")), len(e.PendingFor("dead")))
	}
}

// A channel that lags while the queue overflows loses the oldest events (counted), and one that is up to date is not affected.
func TestAnOverflowWhileOneChannelLagsOnlyCostsTheLaggard(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("a", "b")
	for i := 0; i < MaxPending+10; i++ {
		e.mu.Lock()
		e.queue("raised", Alarm{ID: "license.grace"})
		e.mu.Unlock()
		if i%100 == 99 {
			if p := e.PendingFor("a"); len(p) > 0 {
				e.DoneFor("a", p[len(p)-1].Seq)
			}
		}
	}
	if len(e.PendingFor("b")) != MaxPending || e.Dropped() != 10 {
		t.Errorf("the laggard has %d, dropped %d", len(e.PendingFor("b")), e.Dropped())
	}
	if n := len(e.PendingFor("a")); n >= 100 {
		t.Errorf("the channel that kept up has %d waiting", n)
	}
}

func TestAnInfluxDBChannelIsReadStrictlyAndMayAskForMetrics(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewTLSServer(&hook{})
	defer srv.Close()
	ca := writePEM(t, dir, "ca.pem", srv)
	tok := writeFile(t, dir, "tok", "influx-token\n")
	one := func(extra string) string {
		return `{"channels":[{"name":"tsdb","type":"influxdb","url":"` + srv.URL + `","org":"ops","bucket":"osbc","token_file":"` + tok + `","ca_file":"` + ca + `"` + extra + `}]}`
	}
	chans, err := LoadChannels(writeFile(t, dir, "ok.json", one(`,"metrics_every_seconds":30,"min_severity":"major"`)), "sbc1", "v", t.TempDir())
	if err != nil || len(chans) != 1 || chans[0].Metrics == nil || chans[0].MetricsEvery != 30*time.Second {
		t.Fatalf("%v %+v", err, chans)
	}
	plain, err := LoadChannels(writeFile(t, dir, "plain.json", one("")), "sbc1", "v", t.TempDir())
	if err != nil || plain[0].Metrics != nil {
		t.Fatalf("no metrics were asked for: %v %+v", err, plain)
	}
	for name, extra := range map[string]string{"too often": `,"metrics_every_seconds":5`, "too rarely": `,"metrics_every_seconds":4000`, "negative": `,"metrics_every_seconds":-1`, "a syslog field": `,"addr":"h:1"`, "a webhook field": `,"secret_file":"` + tok + `"`} {
		if _, err := LoadChannels(writeFile(t, dir, "bad.json", one(extra)), "sbc1", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, body := range map[string]string{
		"influx fields on a webhook": `{"channels":[{"name":"a","type":"webhook","url":"https://x/","org":"o"}]}`,
		"influx fields on syslog":    `{"channels":[{"name":"a","type":"syslog","addr":"h:1","bucket":"b"}]}`,
		"metrics on a webhook":       `{"channels":[{"name":"a","type":"webhook","url":"https://x/","metrics_every_seconds":30}]}`,
	} {
		if _, err := LoadChannels(writeFile(t, dir, "x.json", body), "sbc1", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// An event the server refuses for good (a point outside the retention of the bucket, a field of another type) would hold up every later event
// of its channel if it were tried for ever: after three refusals of the same event in a row it is skipped, counted and reported. An error that
// says nothing about the event (the server down, a bad token) never skips.
type rejectSink struct {
	mu     sync.Mutex
	got    []uint64
	reject map[uint64]int // event number: the status to refuse it with
}

func (r *rejectSink) Send(_ context.Context, ev Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.reject[ev.Seq]; st != 0 {
		if st == 400 || st == 413 || st == 422 {
			return &Rejected{Who: "the server", Status: st}
		}
		return errors.New("the server answered 500")
	}
	r.got = append(r.got, ev.Seq)
	return nil
}

func TestAnEventTheServerRefusesForGoodIsSkippedAfterThreeTries(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("tsdb")
	for _, k := range []string{"a", "b", "c"} {
		_ = e.Raise("trunk.tls", k, "")
	}
	var logged []string
	e.SetLogf(func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	s := &rejectSink{reject: map[uint64]int{1: 422}}
	d := &deliverer{e: e, s: s, name: "tsdb"}
	for i := 1; i <= 2; i++ {
		d.run(context.Background())
		if len(s.got) != 0 || len(e.PendingFor("tsdb")) < 3 {
			t.Fatalf("try %d: the event was skipped early: got %v, pending %d", i, s.got, len(e.PendingFor("tsdb")))
		}
	}
	d.run(context.Background())
	if len(s.got) < 2 || s.got[0] != 2 || s.got[1] != 3 { // the later events follow (and the alarm for the channel itself)
		t.Fatalf("after the third refusal: %v", s.got)
	}
	if e.Rejected()["tsdb"] != 1 || len(logged) == 0 || !strings.Contains(strings.Join(logged, " "), "422") {
		t.Errorf("the skip is not counted and reported: %v %v", e.Rejected(), logged)
	}
	// a server that is down is not a refusal of the event: nothing is skipped however long it lasts
	e2, _, _ := newEngine(t)
	e2.Register("tsdb")
	_ = e2.Raise("trunk.tls", "a", "")
	down := &rejectSink{reject: map[uint64]int{1: 500}}
	d2 := &deliverer{e: e2, s: down, name: "tsdb"}
	for i := 0; i < 10; i++ {
		d2.run(context.Background())
	}
	if len(down.got) != 0 || e2.Rejected()["tsdb"] != 0 {
		t.Errorf("an event was skipped for a server that was down")
	}
	// refusals of different events do not add up
	e3, _, _ := newEngine(t)
	e3.Register("tsdb")
	_ = e3.Raise("trunk.tls", "a", "")
	flip := &rejectSink{reject: map[uint64]int{1: 400}}
	d3 := &deliverer{e: e3, s: flip, name: "tsdb"}
	d3.run(context.Background())
	d3.run(context.Background())
	_ = e3.Raise("trunk.tls", "b", "")
	flip.mu.Lock()
	flip.reject = map[uint64]int{2: 400}
	flip.mu.Unlock()
	d3.run(context.Background())
	if e3.Rejected()["tsdb"] != 0 {
		t.Error("refusals of two different events were added up")
	}
}

func TestTheStatusesThatMeanTheEventCanNeverBeWrittenAreRejections(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	dir := t.TempDir()
	w, err := NewWebhook(WebhookConfig{URL: srv.URL, CAFile: writePEM(t, dir, "ca.pem", srv)})
	if err != nil {
		t.Fatal(err)
	}
	for code, rejected := range map[int]bool{400: true, 413: true, 422: true, 401: false, 403: false, 404: false, 429: false, 500: false, 503: false} {
		h.mu.Lock()
		h.code = code
		h.mu.Unlock()
		err := w.Send(context.Background(), sampleEvent())
		var rj *Rejected
		if errors.As(err, &rj) != rejected {
			t.Errorf("%d: rejected=%v, err %v", code, errors.As(err, &rj), err)
		}
	}
}

// A server that refuses EVERY event is a fault of the channel (a field of another type in the bucket, a signature it does not accept), not of
// one event: one event is skipped to try, then the queue is held, the alarm for the channel stays raised and nothing flaps.
func TestAServerThatRefusesEverythingHoldsTheQueueAndTheAlarmStays(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("tsdb")
	for _, k := range []string{"a", "b", "c", "d"} {
		_ = e.Raise("trunk.tls", k, "")
	}
	all := map[uint64]int{}
	for i := uint64(1); i <= 200; i++ {
		all[i] = 400
	}
	s := &rejectSink{reject: all}
	d := &deliverer{e: e, s: s, name: "tsdb"}
	for i := 0; i < 60; i++ { // five minutes of cycles
		d.run(context.Background())
	}
	if e.Rejected()["tsdb"] != 1 {
		t.Errorf("%d events were skipped: one is skipped to try, then the queue is held", e.Rejected()["tsdb"])
	}
	active := 0
	for _, a := range e.Active() {
		if a.ID == "alarm.delivery.failing" && a.Key == "tsdb" {
			active++
		}
	}
	if active != 1 {
		t.Errorf("the alarm for the channel is not raised (%d)", active)
	}
	if h := e.History(500); len(h) > 0 {
		for _, a := range h {
			if a.ID == "alarm.delivery.failing" {
				t.Errorf("the alarm for the channel flapped: %+v", a)
			}
		}
	}
	if len(e.PendingFor("tsdb")) < 4 {
		t.Errorf("the queue was not held: %d left", len(e.PendingFor("tsdb")))
	}
	// the server accepts again: the queue is delivered and the alarm ends
	s.mu.Lock()
	s.reject = nil
	s.mu.Unlock()
	d.run(context.Background())
	d.run(context.Background())
	if len(e.PendingFor("tsdb")) != 0 {
		t.Errorf("left %d", len(e.PendingFor("tsdb")))
	}
	for _, a := range e.Active() {
		if a.ID == "alarm.delivery.failing" && a.Key == "tsdb" {
			t.Error("the alarm did not end when the channel worked again")
		}
	}
}

func TestARejectionNamesTheServer(t *testing.T) {
	var rj *Rejected
	if err := statusError("InfluxDB", 422); !errors.As(err, &rj) || !strings.Contains(err.Error(), "InfluxDB") || !strings.Contains(err.Error(), "422") {
		t.Errorf("%v", err)
	}
}

func TestAnOTLPChannelIsReadStrictlyAndMayAskForMetrics(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewTLSServer(&hook{})
	defer srv.Close()
	ca := writePEM(t, dir, "ca.pem", srv)
	tok := writeFile(t, dir, "tok", "otlp-token\n")
	one := func(extra string) string {
		return `{"channels":[{"name":"otel","type":"otlp","url":"` + srv.URL + `","ca_file":"` + ca + `","bearer_file":"` + tok + `"` + extra + `}]}`
	}
	chans, err := LoadChannels(writeFile(t, dir, "ok.json", one(`,"metrics_every_seconds":60`)), "sbc1", "1.2.3", t.TempDir())
	if err != nil || len(chans) != 1 || chans[0].Metrics == nil || chans[0].MetricsFormat != "otlp" || chans[0].MetricsEvery != time.Minute {
		t.Fatalf("%v %+v", err, chans)
	}
	for name, extra := range map[string]string{"too often": `,"metrics_every_seconds":9`, "an influx field": `,"org":"o"`, "a syslog field": `,"addr":"h:1"`, "a secret": `,"secret_file":"` + tok + `"`} {
		if _, err := LoadChannels(writeFile(t, dir, "bad.json", one(extra)), "sbc1", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
