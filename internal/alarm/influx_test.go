// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLineProtocolEscapesWhatItMust(t *testing.T) {
	got := string(InfluxLine("osbc,x y", [][2]string{{"a b", "c,d=e"}, {"k", "v\nw"}}, []InfluxField{{"s", `q"u\o`}, {"i", int64(7)}, {"n", uint64(3)}}, time.Unix(1700000000, 5)))
	want := `osbc\,x\ y,a\ b=c\,d\=e,k=v_w s="q\"u\\o",i=7i,n=3i 1700000000000000005`
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// a newline in a string field would end the line and start another: it is made a space
	if l := string(InfluxLine("m", nil, []InfluxField{{"d", "a\nb\rc"}}, time.Unix(1, 0))); strings.ContainsAny(strings.TrimSuffix(l, "\n"), "\n\r") {
		t.Errorf("a line was split: %q", l)
	}
}

type influxSrv struct {
	mu    sync.Mutex
	posts []string
	auth  string
	query string
	code  int
}

func (s *influxSrv) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.posts, s.auth, s.query = append(s.posts, string(b)), r.Header.Get("Authorization"), r.URL.Path+"?"+r.URL.RawQuery
	if s.code != 0 {
		w.WriteHeader(s.code)
		return
	}
	w.WriteHeader(204)
}

func TestInfluxGetsTheEventsAndTheMetricsAsLineProtocol(t *testing.T) {
	s := &influxSrv{}
	srv := httptest.NewTLSServer(s)
	defer srv.Close()
	dir := t.TempDir()
	in, err := NewInflux(InfluxConfig{URL: srv.URL, Org: "ops", Bucket: "osbc", CAFile: writePEM(t, dir, "ca.pem", srv), TokenFile: writeFile(t, dir, "tok", "influx-token\n"), Hostname: "sbc1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if s.auth != "Token influx-token" || s.query != "/api/v2/write?bucket=osbc&org=ops&precision=ns" {
		t.Errorf("auth %q query %q", s.auth, s.query)
	}
	line := s.posts[0]
	s.mu.Unlock()
	for _, want := range []string{"osbc_alarm_event,host=sbc1,id=license.grace,kind=raised,severity=critical ", "seq=7i", `detail="ends \"2027-03-01\"] now"`, strconv.FormatInt(sampleEvent().Time.UnixNano(), 10)} {
		if !strings.Contains(line, want) {
			t.Errorf("the line lacks %q: %q", want, line)
		}
	}
	if err := in.WriteLines(context.Background(), []byte("osbc_up value=1i 1\n")); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.code = 401
	s.mu.Unlock()
	if err := in.Send(context.Background(), sampleEvent()); err == nil {
		t.Error("a 401 was taken for a delivery")
	}
}

func TestInfluxRefusesWhatCouldWeakenIt(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, dir, "tok", "t")
	for name, cfg := range map[string]InfluxConfig{
		"plain http":    {URL: "http://influx.example.com", Org: "o", Bucket: "b", TokenFile: tok},
		"no org":        {URL: "https://influx.example.com", Bucket: "b", TokenFile: tok},
		"no bucket":     {URL: "https://influx.example.com", Org: "o", TokenFile: tok},
		"no token":      {URL: "https://influx.example.com", Org: "o", Bucket: "b"},
		"a bad token":   {URL: "https://influx.example.com", Org: "o", Bucket: "b", TokenFile: writeFile(t, dir, "bad", "a b")},
		"a path in url": {URL: "https://influx.example.com/api/v2/write", Org: "o", Bucket: "b", TokenFile: tok},
		"a query":       {URL: "https://influx.example.com/?x=1", Org: "o", Bucket: "b", TokenFile: tok},
	} {
		if _, err := NewInflux(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestBackslashesInATagCannotSwallowTheNextOne(t *testing.T) {
	got := string(InfluxLine("m", [][2]string{{"a", `x\`}, {"b", `y\ z`}}, []InfluxField{{"f", int64(1)}}, time.Unix(1, 0)))
	if got != `m,a=x\\,b=y\\\ z f=1i 1000000000` {
		t.Errorf("%q", got)
	}
}

func TestInfluxLineWritesAFloatField(t *testing.T) {
	got := string(InfluxLine("m", nil, []InfluxField{{"value", 1.5}}, time.Unix(1, 0)))
	if got != "m value=1.5 1000000000" {
		t.Errorf("%q", got)
	}
}
