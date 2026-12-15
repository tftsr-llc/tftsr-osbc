// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func callServer(t *testing.T, cfg Config) (*rig, *httptest.Server) {
	t.Helper()
	g := newRig(t, cfg)
	srv := httptest.NewServer(ControlWith(g.relay, ControlOptions{Port: g.local().Port}))
	t.Cleanup(srv.Close)
	return g, srv
}

type callReply struct {
	code    int
	session string
	body    string
}

func post(t *testing.T, url string, hdr map[string]string, body, ctype string) callReply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), "POST", url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ctype)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return callReply{resp.StatusCode, resp.Header.Get("X-Session"), sb.String()}
}

func offerHeaders() map[string]string {
	return map[string]string{"X-Caller-Source": "127.0.0.1", "X-Caller-Local": "127.0.0.9", "X-Trunk-Allow": "127.0.0.2, 127.0.0.3", "X-Trunk-Local": "127.0.0.10"}
}

func callerOffer(setup string) string {
	return "v=0\r\no=alice 11 12 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=message 40001 TCP/MSRP *\r\n" +
		"a=accept-types:text/plain message/imdn+xml\r\na=path:msrp://127.0.0.1:40001/callerSession1;tcp\r\na=setup:" + setup + "\r\n"
}

func trunkAnswer(setup string) string {
	return "v=0\r\no=trunk 21 22 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=message 40002 TCP/MSRP *\r\n" +
		"a=accept-types:text/plain\r\na=path:msrp://127.0.0.2:40002/trunkSession1;tcp\r\na=setup:" + setup + "\r\n"
}

// An offer that reaches the relay comes out as one made of the relay's values for the trunk, and the answer of the trunk as one for the caller.
func TestACallIsOfferedAndAnsweredThroughTheRelay(t *testing.T) {
	g, srv := callServer(t, testConfig())
	port := g.local().Port
	r := post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("active"), "application/sdp")
	if r.code != 200 || r.session == "" {
		t.Fatalf("%d %q %q", r.code, r.session, r.body)
	}
	toTrunk, err := ParseSDP(r.body)
	if err != nil {
		t.Fatalf("%v in %q", err, r.body)
	}
	if toTrunk.Host != "127.0.0.10" || toTrunk.Port != port || toTrunk.Setup != "passive" || toTrunk.Path[0].Host != "127.0.0.10" || toTrunk.Path[0].Port != port ||
		strings.Join(toTrunk.Types, " ") != "text/plain message/imdn+xml" || toTrunk.SessID != "11" {
		t.Fatalf("%+v", toTrunk)
	}
	for _, leak := range []string{"callerSession1", "40001", "alice", "127.0.0.1\r", "127.0.0.1:"} {
		if strings.Contains(r.body, leak) {
			t.Errorf("the caller's %q is in the offer to the trunk: %q", leak, r.body)
		}
	}
	a := post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, trunkAnswer("active"), "application/sdp")
	if a.code != 200 {
		t.Fatalf("%d %q", a.code, a.body)
	}
	toCaller, err := ParseSDP(a.body)
	if err != nil {
		t.Fatalf("%v in %q", err, a.body)
	}
	// the caller is the active one: the relay is passive, and the caller reaches it at the address it was given
	if toCaller.Host != "127.0.0.9" || toCaller.Port != port || toCaller.Setup != "passive" || toCaller.Path[0].Session == toTrunk.Path[0].Session ||
		strings.Join(toCaller.Types, " ") != "text/plain" || toCaller.SessID != "21" {
		t.Fatalf("%+v", toCaller)
	}
	for _, leak := range []string{"trunkSession1", "40002", "trunk ", "127.0.0.2"} {
		if strings.Contains(a.body, leak) {
			t.Errorf("the trunk's %q is in the answer to the caller: %q", leak, a.body)
		}
	}
	if st := g.relay.Stats(); st.Sessions != 1 {
		t.Fatalf("%+v", st)
	}
	if code, _ := do(t, "DELETE", srv.URL+"/v1/sessions/"+r.session, ""); code != 204 {
		t.Fatalf("delete %d", code)
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("%+v", st)
	}
}

// A caller that is passive is connected to by the relay, which is then the active one.
func TestAPassiveCallerIsConnectedTo(t *testing.T) {
	_, srv := callServer(t, testConfig())
	// the caller listens, as a passive endpoint does from the moment it has sent its offer: the relay connects to it as the session is made
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	offer := strings.ReplaceAll(callerOffer("passive"), "40001", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	r := post(t, srv.URL+"/v1/calls", offerHeaders(), offer, "application/sdp")
	if r.code != 200 {
		t.Fatalf("%d %q", r.code, r.body)
	}
	a := post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, trunkAnswer("active"), "application/sdp")
	d, err := ParseSDP(a.body)
	if a.code != 200 || err != nil || d.Setup != "active" {
		t.Fatalf("%d %v %+v", a.code, err, d)
	}
	// actpass is answered as the relay chooses: it accepts
	r = post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("actpass"), "application/sdp")
	if r.code != 200 {
		t.Fatalf("actpass offer: %d %q", r.code, r.body)
	}
	a = post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, trunkAnswer("active"), "application/sdp")
	if d, err = ParseSDP(a.body); a.code != 200 || err != nil || d.Setup != "passive" {
		t.Fatalf("%d %v %+v", a.code, err, d)
	}
}

func TestAnOfferTheRelayDoesNotTakeIsRefused(t *testing.T) {
	g, srv := callServer(t, testConfig())
	h := offerHeaders()
	for name, c := range map[string]struct {
		hdr   map[string]string
		body  string
		ctype string
		want  int
	}{
		"not application/sdp":             {h, callerOffer("active"), "text/plain", 415},
		"no SDP":                          {h, "", "application/sdp", 422},
		"a file transfer":                 {h, callerOffer("active") + "a=file-selector:name:\"x\"\r\n", "application/sdp", 422},
		"audio":                           {h, strings.Replace(callerOffer("active"), "m=message 40001 TCP/MSRP *", "m=audio 40001 RTP/AVP 0", 1), "application/sdp", 422},
		"a type the relay does not carry": {h, strings.Replace(callerOffer("active"), "text/plain message/imdn+xml", "image/png", 1), "application/sdp", 422},
		"a path that is not the caller's": {h, strings.Replace(callerOffer("passive"), "127.0.0.1:40001", "127.0.0.77:40001", 1), "application/sdp", 422},
		"no caller source":                {without(h, "X-Caller-Source"), callerOffer("active"), "application/sdp", 400},
		"no caller local":                 {without(h, "X-Caller-Local"), callerOffer("active"), "application/sdp", 400},
		"no trunk addresses":              {without(h, "X-Trunk-Allow"), callerOffer("active"), "application/sdp", 400},
		"no trunk local":                  {without(h, "X-Trunk-Local"), callerOffer("active"), "application/sdp", 400},
		"a name as the source":            {with(h, "X-Caller-Source", "example.com"), callerOffer("active"), "application/sdp", 400},
		"a prefix as a trunk address":     {with(h, "X-Trunk-Allow", "10.0.0.0/8"), callerOffer("active"), "application/sdp", 400},
		"an unspecified trunk address":    {with(h, "X-Trunk-Allow", "0.0.0.0"), callerOffer("active"), "application/sdp", 400},
		"too many trunk addresses":        {with(h, "X-Trunk-Allow", strings.Repeat("127.0.0.2,", 17)+"127.0.0.2"), callerOffer("active"), "application/sdp", 400},
	} {
		if r := post(t, srv.URL+"/v1/calls", c.hdr, c.body, c.ctype); r.code != c.want || r.session != "" {
			t.Errorf("%s: %d (%q), want %d", name, r.code, r.body, c.want)
		}
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Errorf("a refused offer left a session: %+v", st)
	}
}

func without(m map[string]string, k string) map[string]string {
	out := map[string]string{}
	for a, b := range m {
		if a != k {
			out[a] = b
		}
	}
	return out
}

func with(m map[string]string, k, v string) map[string]string {
	out := without(m, k)
	out[k] = v
	return out
}

// An answer the relay cannot use ends the session (the signalling service ends the call): the trunk must be the active one, and its path must be one the relay
// may connect to... no: the trunk connects, so only its role and its shape matter.
func TestAnAnswerTheRelayCannotUseEndsTheSession(t *testing.T) {
	g, srv := callServer(t, testConfig())
	for name, doc := range map[string]string{
		"a passive trunk":  trunkAnswer("passive"),
		"an actpass trunk": trunkAnswer("actpass"),
		"not SDP":          "nonsense",
		"audio":            strings.Replace(trunkAnswer("active"), "m=message 40002 TCP/MSRP *", "m=audio 40002 RTP/AVP 0", 1),
	} {
		r := post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("active"), "application/sdp")
		if r.code != 200 {
			t.Fatalf("%s: %d", name, r.code)
		}
		if a := post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, doc, "application/sdp"); a.code != 422 {
			t.Errorf("%s: %d %q", name, a.code, a.body)
		}
		if st := g.relay.Stats(); st.Sessions != 0 {
			t.Errorf("%s: the session is left: %+v", name, st)
		}
	}
}

func TestAnAnswerForNoCallOrTwiceIsRefused(t *testing.T) {
	_, srv := callServer(t, testConfig())
	if a := post(t, srv.URL+"/v1/calls/nosuchcall/answer", nil, trunkAnswer("active"), "application/sdp"); a.code != 404 {
		t.Errorf("no call: %d", a.code)
	}
	r := post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("active"), "application/sdp")
	if a := post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, trunkAnswer("active"), "application/sdp"); a.code != 200 {
		t.Fatalf("%d", a.code)
	}
	if a := post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, trunkAnswer("active"), "application/sdp"); a.code != 409 {
		t.Errorf("twice: %d", a.code)
	}
}

func TestAFullRelayIsBusy(t *testing.T) {
	cfg := testConfig()
	cfg.MaxSessions = 1
	_, srv := callServer(t, cfg)
	if r := post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("active"), "application/sdp"); r.code != 200 {
		t.Fatalf("%d", r.code)
	}
	if r := post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("active"), "application/sdp"); r.code != 503 {
		t.Errorf("a second call: %d", r.code)
	}
}

// Without the relay's port the call interface is off (503): a relay that does not know the port it advertises must not make up one.
func TestWithoutAPortTheCallInterfaceIsOff(t *testing.T) {
	g := newRig(t, testConfig())
	srv := httptest.NewServer(Control(g.relay))
	t.Cleanup(srv.Close)
	if r := post(t, srv.URL+"/v1/calls", offerHeaders(), callerOffer("active"), "application/sdp"); r.code != 503 {
		t.Errorf("%d", r.code)
	}
}
