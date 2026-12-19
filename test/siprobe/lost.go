// SPDX-License-Identifier: AGPL-3.0-only

package main

// LoST routing (docs/LOST.md): the calls, a LoST server and a stand-in for the sidecar that misbehaves.
//
//	lost-server              a LoST server on the container's address, port 3100; the latitude asked about picks the answer; each query is appended
//	                         to /work/lost.log
//	loc-server               a location server (TLS, the certificate of /work/tls/trunk) on the container's address, port 3101: /loc/LAT answers a PIDF-LO of that
//	                         latitude, /loc/redirect a redirect, /loc/junk HTML; each request is appended to /work/loc.log
//	fake-sidecar:MODE        listens where the sidecar does: hang, garbage, evil (a trunk that is not configured), error (500), slow (1.5 s, then psap-b)
//	lost-call:RURI:LOCATION  one call; RURI: urn, fire, test, number, callback; LOCATION: geo=LAT, pidf=LAT, big=LAT, ref=LAT (a reference to the location
//	                         server), refother=LAT (the same at a port nobody lists), refgeo=LAT (a geo URI and a reference), none. Prints which trunk it
//	                         reached and how the call went
//	i3-ids:CASE              one emergency call with the Call-Info headers of CASE (i3ids.go); prints the Call-Info of the INVITE the trunk gets
//	i3-call:CASE             one whole call, with the copies the SBC sent to the logging service's port (i3call.go)
//	lost-load:RATE:SECONDS   service URN calls at RATE a second, each with its own location; the lost-server latency is LOST_LATENCY_MS (lostload.go)
//	lost-cancel              a service URN call cancelled while it waits for the location answer
//	lost-retransmit          the same INVITE sent while it waits, twice more
//	lost-flood:N             N service URN calls at once, then an OPTIONS and an ordinary call: how long each took
//	lost-tcp                 a service URN call from a caller on TCP: the answers must come back on its connection
//	lost-refused:N           N service URN calls the script refuses (a Contact it does not take)
//	lost-broken:HOW:N        N service URN calls Kamailio itself ends: a CSeq of another method, a CSeq that is none, no To, a Proxy-Require
//	lost-failover            a service URN call whose trunk answers 503: what the alternate address (port 5083) gets
//	lost-attack              a service URN call from an address that is not eligible
//	lost-overflow:KIND       a call whose chosen trunk cannot take it (full, 503, 408, silent, ring, both, same, cancel, cancelfirst, retx, count, preempt), see overflow.go

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	lostServerPort = 3100
	psapBPort      = 5081
	psapRPort      = 5082
	psapCPort      = 5084 // the fourth trunk, used by the lab test only
	locServerPort  = 3101
)

var latitude = regexp.MustCompile(`<(?:\w+:)?pos[^>]*>\s*([0-9]+)`)

func lostServer(ip string) error {
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/lost+xml")
		if strings.Contains(string(b), "<listServices") {
			_, _ = io.WriteString(w, `<listServicesResponse xmlns="urn:ietf:params:xml:ns:lost1"><serviceList/></listServicesResponse>`)
			return
		}
		if ms, err := strconv.Atoi(os.Getenv("LOST_LATENCY_MS")); err == nil && ms > 0 && !strings.Contains(string(b), "<listServices") {
			time.Sleep(time.Duration(ms) * time.Millisecond) // the ECRF's latency, for the load check
		}
		mu.Lock()
		if f, err := os.OpenFile(workDir+"/lost.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil { //nolint:gosec // the test reads it from outside the container
			_, _ = f.WriteString(strings.ReplaceAll(string(b), "\n", " ") + "\n")
			_ = f.Close()
		}
		mu.Unlock()
		uri := "sip:911@psap-a.example.com"
		if m := latitude.FindStringSubmatch(string(b)); m != nil {
			switch m[1] {
			case "10":
				uri = "sip:911@psap-b.example.com"
			case "20":
				uri = "sip:911@psap-r.example.com"
			case "30":
				uri = "sip:911@elsewhere.example.com"
			case "40": // answers after the sidecar has given up
				time.Sleep(3 * time.Second)
			case "41": // answers late, in time
				time.Sleep(500 * time.Millisecond)
				uri = "sip:911@psap-b.example.com"
			case "50":
				_, _ = io.WriteString(w, "\x00 not xml")
				return
			}
		}
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><findServiceResponse xmlns="urn:ietf:params:xml:ns:lost1">`+
			`<mapping expires="NO-CACHE" lastUpdated="2020-01-01T00:00:00Z" source="x.example.com" sourceId="s1">`+
			`<service>urn:service:sos</service><uri>%s</uri></mapping><path><via source="x.example.com"/></path></findServiceResponse>`, uri)
	})
	srv := &http.Server{Addr: net.JoinHostPort(ip, strconv.Itoa(lostServerPort)), Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

func fakeSidecar(mode string) error {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if f, err := os.OpenFile(workDir+"/sidecar.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil { //nolint:gosec // the test reads it from outside the container
			_, _ = f.WriteString(r.Header.Get("Lost-Sip-Call-Id") + "\n")
			_ = f.Close()
		}
		switch mode {
		case "hang":
			time.Sleep(30 * time.Second)
		case "garbage":
			_, _ = io.WriteString(w, "trunk=psap-b\r\nX: y\x00$var(x)")
		case "evil":
			_, _ = io.WriteString(w, "trunk=nowhere")
		case "error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "trunk=psap-b")
		case "slow":
			time.Sleep(1500 * time.Millisecond)
			_, _ = io.WriteString(w, "trunk=psap-b")
		}
	})
	srv := &http.Server{Addr: "127.0.0.1:8095", Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

// lostTrunks are the three trunks of the LoST tests: the default one is the probe's usual trunk.
type lostTrunks struct {
	peers map[string]*peer
	ports map[string]int
}

func (e *env) lostTrunks() (*lostTrunks, error) {
	t := &lostTrunks{peers: map[string]*peer{"carrier-a": e.trunk}, ports: map[string]int{"carrier-a": trunkPort, "psap-b": psapBPort, "psap-r": psapRPort, "psap-c": psapCPort}}
	for _, n := range []string{"psap-b", "psap-r", "psap-c"} {
		p, err := listen(e.ip, e.ip, t.ports[n])
		if err != nil {
			return nil, err
		}
		t.peers[n] = p
	}
	return t, nil
}

// invite waits for the INVITE of the call at any trunk.
func (t *lostTrunks) invite(id string, d time.Duration) (name, msg string) {
	for end := time.Now().Add(d); time.Now().Before(end); {
		for _, n := range []string{"carrier-a", "psap-b", "psap-r", "psap-c"} {
			if m := t.peers[n].recvMatching(20*time.Millisecond, forCall(id, isRequest("INVITE"))); m != "" {
				return n, m
			}
		}
	}
	return "none", ""
}

func pidfLO(lat, filler string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10" ` +
		`xmlns:gml="http://www.opengis.net/gml" entity="pres:caller@example.com"><tuple id="a"><status><gp:geopriv><gp:location-info>` +
		`<gml:Point srsName="urn:ogc:def:crs:EPSG::4326"><gml:pos>` + lat + ` 1</gml:pos></gml:Point></gp:location-info><gp:usage-rules/></gp:geopriv></status>` +
		"</tuple>" + filler + "</presence>"
}

// lostInvite is the INVITE of a call: its Request-URI by kind, its location as loc says.
func (e *env) lostInvite(c *call, kind, loc string) string {
	ruri, extra := "urn:service:sos", "Call-Info: <urn:emergency:uid:callid:abc123:bcf.example.com>;purpose=emergency-CallId\r\n"+
		"Call-Info: <https://x.example.com/i>;purpose=info, <urn:emergency:uid:incidentid:inc789:bcf.example.com>;purpose=emergency-IncidentId\r\n"
	switch kind {
	case "fire":
		ruri = "urn:service:sos.fire"
	case "test":
		ruri = "urn:service:test.sos"
	case "number":
		ruri = fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort)
	case "933":
		ruri = fmt.Sprintf("sip:933@%s:%d", e.ip, sbcPort)
	case "regularA": // a regular call to the default trunk (the route of the prefix 1)
		ruri, extra = fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), ""
	case "regular":
		ruri, extra = fmt.Sprintf("sip:7001@%s:%d", e.ip, sbcPort), ""
	case "callback":
		ruri = fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort)
		extra += "Priority: emergency\r\nResource-Priority: esnet.1\r\n"
	}
	how, lat, _ := strings.Cut(loc, "=")
	if how == "lab" { // the lab test: a PIDF-LO of the call generator's data, and Call and Incident IDs of this call alone (the lab server keeps a log of every client)
		extra = strings.NewReplacer("abc123", "cid"+c.id, "inc789", "inc"+c.id).Replace(extra)
		body, ok := labPIDF[lat]
		if !ok {
			body = "<presence/>"
		}
		extra += "Geolocation: <cid:loc1@probe>\r\nGeolocation-Routing: yes\r\n"
		m := c.request("INVITE", ruri, "", 1, nil, extra)
		head, sdp, _ := strings.Cut(m, "\r\n\r\n")
		const b = "bnd7"
		sdp = "--" + b + "\r\nContent-Type: application/sdp\r\n\r\n" + sdp +
			"\r\n--" + b + "\r\nContent-Type: application/pidf+xml\r\nContent-ID: <loc1@probe>\r\n\r\n" + body + "\r\n--" + b + "--\r\n"
		return fixLength(strings.Replace(head, "Content-Type: application/sdp", "Content-Type: multipart/mixed;boundary="+b, 1) + "\r\n\r\n" + sdp)
	}
	switch how {
	case "geo":
		extra += "Geolocation: <geo:" + lat + ",1>\r\nGeolocation-Routing: yes\r\n"
	case "ref":
		extra += fmt.Sprintf("Geolocation: <https://%s:%d/loc/%s>\r\nGeolocation-Routing: yes\r\n", e.ip, locServerPort, lat)
	case "refother":
		extra += fmt.Sprintf("Geolocation: <https://%s:%d/loc/%s>\r\nGeolocation-Routing: yes\r\n", e.ip, locServerPort+1, lat)
	case "refgeo":
		extra += fmt.Sprintf("Geolocation: <geo:%s,1>, <https://%s:%d/loc/other>\r\nGeolocation-Routing: yes\r\n", lat, e.ip, locServerPort)
	case "pidf", "big":
		filler := ""
		if how == "big" {
			filler = "<!-- " + strings.Repeat("x", 12000) + " -->"
		}
		extra += "Geolocation: <cid:loc1@probe>\r\nGeolocation-Routing: yes\r\n"
		m := c.request("INVITE", ruri, "", 1, nil, extra)
		head, body, _ := strings.Cut(m, "\r\n\r\n")
		const b = "bnd7"
		body = "--" + b + "\r\nContent-Type: application/sdp\r\n\r\n" + body +
			"\r\n--" + b + "\r\nContent-Type: application/pidf+xml\r\nContent-ID: <loc1@probe>\r\n\r\n" + pidfLO(lat, filler) + "\r\n--" + b + "--\r\n"
		return fixLength(strings.Replace(head, "Content-Type: application/sdp", "Content-Type: multipart/mixed;boundary="+b, 1) + "\r\n\r\n" + body)
	}
	return c.request("INVITE", ruri, "", 1, nil, extra)
}

func status(m string) string {
	f := strings.Fields(firstLine(m))
	if len(f) < 2 {
		return "none"
	}
	return f[1]
}

func finalFor(id string) func(string) bool {
	return forCall(id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") })
}

func (e *env) lostCall(kind, loc string) string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := "lc" + strconv.FormatInt(time.Now().UnixNano()%1000000000000, 10)
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	start := time.Now()
	e.caller.send(sbcPort, e.lostInvite(c, kind, loc))
	name, inv := t.invite(id, 6*time.Second)
	if inv == "" {
		return "trunk=none status=" + status(e.caller.recvMatching(time.Second, finalFor(id)))
	}
	ms := time.Since(start).Milliseconds()
	trunk := t.peers[name]
	route := strings.Join(headers(inv, "Route"), ",")
	if route == "" {
		route = "-"
	}
	out := fmt.Sprintf("trunk=%s ruri=%s route=%s ms=%d", name, strings.Fields(inv)[1], route, ms)
	if strings.HasPrefix(loc, "lab=") {
		out += " callid=cid" + id
	}
	answer := fixLength(strings.ReplaceAll(strings.Replace(reply(inv, "200 OK", "tt"+id, true), fmt.Sprintf(":%d>", trunkPort), fmt.Sprintf(":%d>", t.ports[name]), 1), "TRUNKIP", e.ip))
	trunk.send(sbcPort, answer)
	ok200 := e.caller.recvMatching(3*time.Second, forCall(id, isStatus("200")))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return out + " status=none"
	}
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, t.ports[name])
	e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, []string{rrs[0]}, ""))
	ack := trunk.recvMatching(3*time.Second, forCall(id, isRequest("ACK")))
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 2, []string{rrs[0]}, ""))
	bye := trunk.recvMatching(3*time.Second, forCall(id, isRequest("BYE")))
	if bye != "" {
		trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(bye, "200 OK", "", false), "TRUNKIP", e.ip)))
	}
	done := e.caller.recvMatching(3*time.Second, forCall(id, isStatus("200"))) != ""
	return out + fmt.Sprintf(" status=200 anchored=%v ack=%v bye=%v", e.anchored(ok200), ack != "", done)
}

// cancelOf is the CANCEL of an INVITE: the same Request-URI, Via, From, To and Call-ID, with no body.
func cancelOf(invite string) string {
	head, _, _ := strings.Cut(invite, "\r\n\r\n")
	var out []string
	for i, l := range strings.Split(head, "\r\n") {
		switch {
		case i == 0:
			out = append(out, "CANCEL"+strings.TrimPrefix(l, "INVITE"))
		case strings.HasPrefix(l, "Via:"), strings.HasPrefix(l, "From:"), strings.HasPrefix(l, "To:"), strings.HasPrefix(l, "Call-ID:"), strings.HasPrefix(l, "Max-Forwards:"):
			out = append(out, l)
		case strings.HasPrefix(l, "CSeq:"):
			out = append(out, "CSeq: 1 CANCEL")
		}
	}
	return strings.Join(out, "\r\n") + "\r\nContent-Length: 0\r\n\r\n"
}

func (e *env) lostCancel() string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	c := &call{id: "lx1", fromTag: "flx1", ip: e.ip}
	inv := e.lostInvite(c, "urn", "geo=41")
	e.caller.send(sbcPort, inv)
	time.Sleep(150 * time.Millisecond)
	e.caller.send(sbcPort, cancelOf(inv))
	cancel := e.caller.recvMatching(time.Second, forCall("lx1", func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && strings.Contains(m, "1 CANCEL")
	}))
	final := e.caller.recvMatching(3*time.Second, forCall("lx1", func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 4") && strings.Contains(m, "1 INVITE")
	}))
	if final != "" {
		ack := strings.Replace(strings.Replace(cancelOf(inv), "CANCEL ", "ACK ", 1), "1 CANCEL", "1 ACK", 1)
		to := headers(final, "To")
		e.caller.send(sbcPort, strings.Replace(ack, "To: "+headers(inv, "To")[0], "To: "+to[0], 1))
	}
	// the INVITE again, as a caller whose 487 was lost would send it: the same answer, and no call
	e.caller.send(sbcPort, inv)
	again := status(e.caller.recvMatching(time.Second, forCall("lx1", func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") })))
	name, _ := t.invite("lx1", time.Second)
	return fmt.Sprintf("cancel=%s invite=%s again=%s trunk=%s", status(cancel), status(final), again, name)
}

func (e *env) lostRetransmit() string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	c := &call{id: "lr1", fromTag: "flr1", ip: e.ip}
	inv := e.lostInvite(c, "urn", "geo=41")
	for range 3 {
		e.caller.send(sbcPort, inv)
		time.Sleep(120 * time.Millisecond)
	}
	// every INVITE any trunk gets for the call, told apart by the Via the SBC wrote (a transaction's own retransmissions share it)
	branches := map[string]string{}
	var failures []string
	for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); {
		for _, n := range []string{"carrier-a", "psap-b", "psap-r"} {
			if m := t.peers[n].recvMatching(20*time.Millisecond, forCall("lr1", isRequest("INVITE"))); m != "" {
				branches[headers(m, "Via")[0]] = n
			}
		}
		if m := e.caller.recvMatching(10*time.Millisecond, finalFor("lr1")); m != "" {
			failures = append(failures, status(m))
		}
	}
	names := make([]string, 0, len(branches))
	for _, n := range branches {
		names = append(names, n)
	}
	return fmt.Sprintf("invites=%d trunks=%s finals=%s", len(branches), strings.Join(names, "+"), strings.Join(failures, "+"))
}

func (e *env) lostFlood(n int) string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	start := time.Now()
	for i := range n {
		id := fmt.Sprintf("lf%d", i)
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		e.caller.send(sbcPort, e.lostInvite(c, "urn", fmt.Sprintf("geo=%d", 60+i%20)))
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	// an OPTIONS and an ordinary call while the location queries hang
	opt := &call{id: "lopt", fromTag: "flopt", ip: e.ip}
	sent := time.Now()
	e.attack.send(sbcPort, strings.Replace(opt.request("OPTIONS", fmt.Sprintf("sip:%s:%d", e.ip, sbcPort), "", 1, nil, ""), "SIP/2.0/UDP "+e.ip+":5070", "SIP/2.0/UDP 127.0.0.1:5090", 1))
	options := int64(-1)
	if e.attack.recvMatching(3*time.Second, isStatus("200")) != "" {
		options = time.Since(sent).Milliseconds()
	}
	ord := &call{id: "lord", fromTag: "flord", ip: e.ip}
	sent = time.Now()
	e.caller.send(sbcPort, ord.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	ordinary := int64(-1)
	seen := map[string]int64{}
	idOf := regexp.MustCompile(`Call-ID: (l[a-z0-9]+)@probe`)
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end) && (len(seen) < n || ordinary < 0); {
		m := e.trunk.recvMatching(200*time.Millisecond, isRequest("INVITE"))
		id := idOf.FindStringSubmatch(m)
		switch {
		case id == nil:
		case id[1] == "lord":
			if ordinary < 0 {
				ordinary = time.Since(sent).Milliseconds()
			}
		default:
			if _, ok := seen[id[1]]; !ok {
				seen[id[1]] = time.Since(start).Milliseconds()
			}
		}
	}
	quick, last := 0, int64(0)
	for _, ms := range seen {
		if ms < 500 {
			quick++
		}
		last = max(last, ms)
	}
	_ = t
	return fmt.Sprintf("options_ms=%d ordinary_ms=%d urn=%d quick=%d last_ms=%d", options, ordinary, len(seen), quick, last)
}

func (e *env) lostAttack() string {
	c := &call{id: "la1", fromTag: "fla1", ip: e.ip}
	inv := strings.Replace(e.lostInvite(c, "urn", "geo=10"), "SIP/2.0/UDP "+e.ip+":5070", "SIP/2.0/UDP 127.0.0.1:5090", 1)
	e.attack.send(sbcPort, inv)
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	name, _ := t.invite("la1", 1500*time.Millisecond)
	return fmt.Sprintf("status=%s trunk=%s", status(e.attack.recvMatching(time.Second, finalFor("la1"))), name)
}

// lostTCP is a service URN call over TCP: every answer to it is sent by a lost worker or relayed on the connection it came on.
func (e *env) lostTCP() string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(e.ip, strconv.Itoa(sbcPort)))
	if err != nil {
		return "ERROR " + err.Error()
	}
	defer func() { _ = conn.Close() }()
	var got strings.Builder
	read := func(want string, d time.Duration) bool {
		_ = conn.SetReadDeadline(time.Now().Add(d))
		buf := make([]byte, 8192)
		for !strings.Contains(got.String(), want) {
			n, err := conn.Read(buf)
			if err != nil {
				return false
			}
			got.Write(buf[:n])
		}
		return true
	}
	c := &call{id: "lt1", fromTag: "flt1", ip: e.ip}
	inv := e.lostInvite(c, "urn", "geo=10")
	inv = strings.Replace(inv, "SIP/2.0/UDP", "SIP/2.0/TCP", 1)
	if _, err := conn.Write([]byte(inv)); err != nil {
		return "ERROR " + err.Error()
	}
	trying := read("SIP/2.0 100", 2*time.Second)
	name, out := t.invite("lt1", 3*time.Second)
	if out == "" {
		return "trunk=none got=" + firstLine(got.String())
	}
	answer := fixLength(strings.ReplaceAll(strings.Replace(reply(out, "200 OK", "ttlt1", true), fmt.Sprintf(":%d>", trunkPort), fmt.Sprintf(":%d>", t.ports[name]), 1), "TRUNKIP", e.ip))
	t.peers[name].send(sbcPort, answer)
	return fmt.Sprintf("trunk=%s trying=%v ok=%v", name, trying, read("SIP/2.0 200", 3*time.Second))
}

// lostRefused sends calls of an eligible source that the script refuses before it would route them.
func (e *env) lostRefused(n int) string {
	var got []string
	for i := range n {
		id := fmt.Sprintf("lb%d", i)
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		inv := e.lostInvite(c, "urn", "geo=10")
		inv = strings.Replace(inv, "Contact: <", "Contact: *, <", 1)
		e.caller.send(sbcPort, inv)
		got = append(got, status(e.caller.recvMatching(2*time.Second, finalFor(id))))
		time.Sleep(50 * time.Millisecond)
	}
	return strings.Join(got, ",")
}

// lostBroken sends INVITEs of an eligible source that the SIP server ends before, or inside, the script's checks. No answer is waited for.
func (e *env) lostBroken(how string, n int) string {
	for i := range n {
		id := fmt.Sprintf("lk%s%d", how, i)
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		inv := e.lostInvite(c, "urn", "geo=10")
		switch how {
		case "method":
			inv = strings.Replace(inv, "CSeq: 1 INVITE", "CSeq: 1 BYE", 1)
		case "cseq":
			inv = strings.Replace(inv, "CSeq: 1 INVITE", "CSeq: none", 1)
		case "noto":
			inv = strings.Replace(inv, "\r\nTo: ", "\r\nX-To: ", 1)
		case "require":
			inv = strings.Replace(inv, "\r\nCSeq:", "\r\nProxy-Require: nothing\r\nCSeq:", 1)
		}
		e.caller.send(sbcPort, inv)
		time.Sleep(50 * time.Millisecond)
	}
	return "sent"
}

func (e *env) lostFailover() string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	alt, err := listen(e.ip, e.ip, psapBPort+2)
	if err != nil {
		return "ERROR " + err.Error()
	}
	c := &call{id: "lfo1", fromTag: "flfo1", ip: e.ip}
	e.caller.send(sbcPort, e.lostInvite(c, "urn", "geo=10"))
	first := t.peers["psap-b"].recvMatching(4*time.Second, forCall("lfo1", isRequest("INVITE")))
	if first == "" {
		return "first=none"
	}
	t.peers["psap-b"].send(sbcPort, fixLength(strings.ReplaceAll(reply(first, "503 Service Unavailable", "tf", false), "TRUNKIP", e.ip)))
	second := alt.recvMatching(4*time.Second, forCall("lfo1", isRequest("INVITE")))
	if second == "" {
		return "second=none"
	}
	return fmt.Sprintf("first=%s second=%s ruri=%s", strings.Join(headers(first, "Route"), ","), strings.Join(headers(second, "Route"), ","), strings.Fields(second)[1])
}

// lostScenario runs the LoST scenarios; ok says whether the name is one.
func (e *env) lostScenario(name string) (string, bool) {
	head, rest, _ := strings.Cut(name, ":")
	switch head {
	case "i3-ids":
		return e.i3IDs(rest), true
	case "i3-call":
		return e.i3Call(rest), true
	case "lost-call":
		kind, loc, _ := strings.Cut(rest, ":")
		return e.lostCall(kind, loc), true
	case "lost-load":
		rate, secs, _ := strings.Cut(rest, ":")
		r, err1 := strconv.Atoi(rate)
		sec, err2 := strconv.Atoi(secs)
		if err1 != nil || err2 != nil || r < 1 || sec < 1 {
			return "ERROR lost-load:RATE:SECONDS", true
		}
		return e.lostLoad(r, sec), true
	case "lost-cancel":
		return e.lostCancel(), true
	case "lost-retransmit":
		return e.lostRetransmit(), true
	case "lost-flood":
		n, err := strconv.Atoi(rest)
		if err != nil {
			return "ERROR " + err.Error(), true
		}
		return e.lostFlood(n), true
	case "lost-tcp":
		return e.lostTCP(), true
	case "lost-broken":
		how, count, _ := strings.Cut(rest, ":")
		n, err := strconv.Atoi(count)
		if err != nil {
			return "ERROR " + err.Error(), true
		}
		return e.lostBroken(how, n), true
	case "lost-failover":
		return e.lostFailover(), true
	case "lost-refused":
		n, err := strconv.Atoi(rest)
		if err != nil {
			return "ERROR " + err.Error(), true
		}
		return e.lostRefused(n), true
	case "lost-attack":
		return e.lostAttack(), true
	case "lost-overflow":
		return e.lostOverflow(rest), true
	}
	return "", false
}

// locServer is a location server over TLS (RFC 6753): the path says what it answers.
func locServer(ip string) error {
	cert, err := tls.LoadX509KeyPair(workDir+"/tls/trunk.crt", workDir+"/tls/trunk.key")
	if err != nil {
		return err
	}
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if f, err := os.OpenFile(workDir+"/loc.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil { //nolint:gosec // the test reads it from outside the container
			cert := "no"
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				cert = "yes"
			}
			_, _ = fmt.Fprintf(f, "%s %s accept=%s cert=%s\n", r.Method, r.URL.Path, r.Header.Get("Accept"), cert)
			_ = f.Close()
		}
		mu.Unlock()
		lat := strings.TrimPrefix(r.URL.Path, "/loc/")
		switch lat {
		case "redirect":
			http.Redirect(w, r, "/loc/10", http.StatusTemporaryRedirect)
		case "junk":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>not a location</html>")
		default:
			if n, err := strconv.Atoi(lat); err != nil || n < 0 || n > 90 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/pidf+xml")
			_, _ = io.WriteString(w, pidfLO(strconv.Itoa(mustAtoi(lat)), ""))
		}
	})
	srv := &http.Server{Addr: net.JoinHostPort(ip, strconv.Itoa(locServerPort)), Handler: h, ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}}
	return srv.ListenAndServeTLS("", "")
}

func mustAtoi(s string) int { n, _ := strconv.Atoi(s); return n }
