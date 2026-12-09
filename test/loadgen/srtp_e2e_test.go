// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rekeyer stands in for an SBC that ends SRTP: it rewrites the SDP of both sides and relays the audio between them,
// decrypting with one side's key and encrypting with its own.
type rekeyer struct {
	t        *testing.T
	plainFar bool // offer the far end plain RTP (media_security off)
	plainAns bool // answer the caller with plain RTP although it offered SRTP
	spoil    int  // flip a bit in every n-th packet toward the far end

	mu      sync.Mutex
	calls   map[string]*relayed
	spoiled atomic.Int64
}

type relayed struct {
	farSide, callerSide *net.UDPConn // what each of them sends to
	caller, far         netip.AddrPort
	callerKey           sdpCrypto
	toCaller, toFar     [2]sdpCrypto // the relay's own keys: SHA1_80, SHA1_32
}

func newRekeyer(t *testing.T) *rekeyer { return &rekeyer{t: t, calls: map[string]*relayed{}} }

func (r *rekeyer) socket() *net.UDPConn {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		panic(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

func (r *rekeyer) keys() [2]sdpCrypto {
	return [2]sdpCrypto{{tag: 2, suite: suiteSHA1_80, key: newSRTPKey()}, {tag: 3, suite: suiteSHA1_32, key: newSRTPKey()}}
}

// pump relays one direction. A nil key means that side is plain.
func (r *rekeyer) pump(in, out *net.UDPConn, to func() netip.AddrPort, open, seal func() *sdpCrypto, spoil int) {
	var rx, tx *srtpContext
	buf := make([]byte, 2048)
	for count := 1; ; count++ {
		n, _, err := in.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if k := open(); k != nil {
			if rx == nil {
				rx = newSRTPContext(k.key, k.suite)
			}
			m, ok := rx.open(buf[:n])
			if !ok {
				continue
			}
			n = m
		}
		if k := seal(); k != nil {
			if tx == nil {
				tx = newSRTPContext(k.key, k.suite)
			}
			n = tx.seal(buf, n)
		}
		if spoil > 0 && count%spoil == 0 {
			buf[n-1] ^= 1
			r.spoiled.Add(1)
		}
		r.send(out, buf[:n], to())
	}
}

// send is the relay's send. It talks in both directions of a flow, so like the generator it can have its first packet
// dropped by a conntrack clash (see retryable) and sends that one again. What it cannot send fails the test: a packet
// lost in the relay must never pass for, or hide, one that the generator lost.
func (r *rekeyer) send(out *net.UDPConn, p []byte, to netip.AddrPort) {
	_, err := out.WriteToUDPAddrPort(p, to)
	if errno, ok := errnoOf(err); ok && retryable(errno) {
		_, err = out.WriteToUDPAddrPort(p, to)
	}
	if err != nil && !errors.Is(err, net.ErrClosed) {
		r.t.Errorf("the relay could not send: %v", err)
	}
}

func withSDP(raw, body []byte) []byte {
	head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
	var keep []string
	for _, l := range strings.Split(head, "\r\n") {
		if !strings.HasPrefix(l, "Content-Length:") {
			keep = append(keep, l)
		}
	}
	return []byte(strings.Join(keep, "\r\n") + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + string(body))
}

type rekeyConn struct {
	packetConn
	r    *rekeyer
	role string
}

func (c *rekeyConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	m, err := parseMessage(b)
	if err == nil && len(m.body) > 0 {
		if _, method := m.cseq(); method == "INVITE" {
			b = c.r.rewrite(c.role, m, b)
		}
	}
	return c.packetConn.WriteToUDPAddrPort(b, to)
}

func (r *rekeyer) rewrite(role string, m *message, raw []byte) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := m.get("Call-ID")
	at, _ := mediaAddress(m.body)
	_, crypto := audioCrypto(m.body)
	c := r.calls[id]
	if role == "caller" {
		if c == nil {
			c = &relayed{farSide: r.socket(), callerSide: r.socket(), caller: at, toCaller: r.keys(), toFar: r.keys()}
			if len(crypto) > 0 {
				c.callerKey = crypto[0]
			}
			r.calls[id] = c
		}
		here := c.farSide.LocalAddr().(*net.UDPAddr).AddrPort()
		if r.plainFar {
			return withSDP(raw, buildSDP(here))
		}
		return withSDP(raw, buildSDP(here, c.toFar[0], c.toFar[1]))
	}
	if c == nil {
		return raw
	}
	if !c.far.IsValid() {
		c.far = at
		var farSends, farGets *sdpCrypto
		if len(crypto) > 0 {
			farSends = &crypto[0]
			// the far end took one of the offered suites; what is sent to it uses the relay's key of that suite
			for i := range c.toFar {
				if c.toFar[i].tag == crypto[0].tag {
					farGets = &c.toFar[i]
				}
			}
		}
		callerSends, callerGets := &c.callerKey, &c.toCaller[0]
		if r.plainAns {
			callerGets = nil
		}
		fixed := func(k *sdpCrypto) func() *sdpCrypto { return func() *sdpCrypto { return k } }
		far, caller := c.far, c.caller
		go r.pump(c.farSide, c.callerSide, func() netip.AddrPort { return caller }, fixed(farSends), fixed(callerGets), 0)
		go r.pump(c.callerSide, c.farSide, func() netip.AddrPort { return far }, fixed(callerSends), fixed(farGets), r.spoil)
	}
	here := c.callerSide.LocalAddr().(*net.UDPAddr).AddrPort()
	if r.plainAns {
		return withSDP(raw, buildSDP(here))
	}
	answer := c.toCaller[0]
	answer.tag = c.callerKey.tag
	return withSDP(raw, buildSDP(here, answer))
}

func (r *rekeyer) wrap(role string, c packetConn) packetConn {
	return &rekeyConn{packetConn: c, r: r, role: role}
}

func srtpConfig(mode string) Config {
	cfg := testConfig()
	cfg.SRTP = mode
	cfg.Hold = 400 * time.Millisecond
	// a relay on a busy machine needs longer than testConfig gives to pass on what was in flight when the talking
	// stopped; everything must still arrive
	cfg.Drain = 300 * time.Millisecond
	return cfg
}

func wantClean(t *testing.T, r *Report, calls int) {
	t.Helper()
	if r.Answered != calls || r.Failed != 0 || r.SilentStreams != 0 || r.RTP.AuthFailures != 0 || r.RTP.Foreign != 0 || !r.OK() {
		t.Fatalf("%+v", r)
	}
	if r.RTP.Sent < uint64(calls)*20 || r.RTP.Received != r.RTP.Sent { //nolint:gosec // a small count
		t.Errorf("rtp %+v", r.RTP)
	}
	if len(r.Unexpected) != 0 {
		t.Errorf("unexpected %v", r.Unexpected)
	}
}

// With nothing between them each side gets the other's own key, which is what a relay that forwards SRTP unchanged
// looks like: the report says so.
func TestSRTPCallsWithKeysPassedThrough(t *testing.T) {
	r := runTest(t, srtpConfig("both"))
	wantClean(t, r, 10)
	if r.SRTP == nil || *r.SRTP != (SRTPReport{PassedThrough: 10}) {
		t.Errorf("srtp %+v", r.SRTP)
	}
}

func TestSRTPOnBothLegsThroughARekeyingRelay(t *testing.T) {
	for _, suite := range []*srtpSuite{suiteSHA1_80, suiteSHA1_32} {
		cfg := srtpConfig("both")
		cfg.TrunkSuite = suite
		cfg.wrap = newRekeyer(t).wrap
		r := runTest(t, cfg)
		wantClean(t, r, 10)
		if r.SRTP == nil || *r.SRTP != (SRTPReport{Rekeyed: 10}) {
			t.Errorf("%s: srtp %+v", suite.name, r.SRTP)
		}
	}
}

func TestSRTPOnTheCallerLegOnly(t *testing.T) {
	cfg := srtpConfig("caller")
	relay := newRekeyer(t)
	relay.plainFar = true
	cfg.wrap = relay.wrap
	r := runTest(t, cfg)
	wantClean(t, r, 10)
	if r.SRTP == nil || *r.SRTP != (SRTPReport{}) {
		t.Errorf("srtp %+v", r.SRTP)
	}
}

func TestSRTPAuthenticationFailuresAreNotLoss(t *testing.T) {
	cfg := srtpConfig("both")
	relay := newRekeyer(t)
	relay.spoil = 5
	cfg.wrap = relay.wrap
	r := runTest(t, cfg)
	if r.RTP.AuthFailures == 0 || r.RTP.AuthFailures != uint64(relay.spoiled.Load()) { //nolint:gosec // a count
		t.Errorf("%d authentication failures for %d spoiled packets", r.RTP.AuthFailures, relay.spoiled.Load())
	}
	if r.RTP.LostPercent != 0 || r.RTP.Received+r.RTP.AuthFailures != r.RTP.Sent || r.OK() {
		t.Errorf("%+v ok=%v", r.RTP, r.OK())
	}
}

// A far end that is not offered what the run is meant to test refuses the call: nothing else would show that the run
// measures something other than what was asked.
func TestSRTPRunRefusesTheWrongOffer(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  func() Config
		want string
	}{
		"caller only, far end offered SRTP": {func() Config { return srtpConfig("caller") }, "trunk offered SRTP"},
		"both, far end offered plain RTP": {func() Config {
			cfg := srtpConfig("both")
			relay := newRekeyer(t)
			relay.plainFar = true
			cfg.wrap = relay.wrap
			return cfg
		}, "trunk not offered SRTP"},
		"both, suite not offered": {func() Config {
			cfg := srtpConfig("both")
			cfg.TrunkSuite = suiteSHA1_32
			return cfg
		}, "trunk not offered SRTP"},
	} {
		r := runTest(t, c.cfg())
		found := false
		for k := range r.Unexpected {
			found = found || strings.HasPrefix(k, c.want)
		}
		if r.Answered != 0 || r.Failed != 10 || r.FailuresByStatus["488"] != 10 || !found {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestSRTPOfferAnsweredWithPlainRTPFails(t *testing.T) {
	cfg := srtpConfig("both")
	relay := newRekeyer(t)
	relay.plainAns = true
	cfg.wrap = relay.wrap
	r := runTest(t, cfg)
	if r.Failed != 10 || r.SRTPRefused != 10 || r.BYEsFailed != 0 || r.OK() {
		t.Fatalf("%+v", r)
	}
	var b strings.Builder
	r.WriteText(&b)
	for _, want := range []string{"SRTP answer unusable", "authentication failures", "SRTP keys"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, b.String())
		}
	}
	j, _ := json.Marshal(r)
	for _, want := range []string{`"auth_failures"`, `"srtp_answers_unusable":10`, `"calls_keys_passed_through"`, `"calls_rekeyed"`} {
		if !bytes.Contains(j, []byte(want)) {
			t.Errorf("json lacks %s: %s", want, j)
		}
	}
}

func TestSRTPWithoutAudio(t *testing.T) {
	cfg := srtpConfig("both")
	cfg.Media = false
	r := runTest(t, cfg)
	if r.Answered != 10 || !r.OK() || r.SRTP == nil || r.SRTP.PassedThrough != 10 {
		t.Fatalf("%+v %+v", r, r.SRTP)
	}
}

func TestSRTPFlags(t *testing.T) {
	cfg, _, err := parseFlags(goodArgs, &strings.Builder{})
	if err != nil || cfg.SRTP != "" || cfg.TrunkSuite != suiteSHA1_80 {
		t.Fatalf("%v %+v", err, cfg)
	}
	for _, mode := range []string{"caller", "both"} {
		cfg, _, err := parseFlags(append(append([]string{}, goodArgs...), "-srtp", mode), &strings.Builder{})
		if err != nil || cfg.SRTP != mode {
			t.Fatalf("%v %+v", err, cfg)
		}
	}
	cfg, _, err = parseFlags(append(append([]string{}, goodArgs...), "-srtp", "both", "-srtp-trunk-suite", "AES_CM_128_HMAC_SHA1_32"), &strings.Builder{})
	if err != nil || cfg.TrunkSuite != suiteSHA1_32 {
		t.Fatalf("%v %+v", err, cfg)
	}
	for name, extra := range map[string][]string{
		"unknown mode":          {"-srtp", "yes"},
		"far end alone":         {"-srtp", "trunk"},
		"unknown suite":         {"-srtp", "both", "-srtp-trunk-suite", "AEAD_AES_128_GCM"},
		"suite without far leg": {"-srtp", "caller", "-srtp-trunk-suite", "AES_CM_128_HMAC_SHA1_32"},
		"suite without srtp":    {"-srtp-trunk-suite", "AES_CM_128_HMAC_SHA1_32"},
	} {
		if cfg, _, err := parseFlags(append(append([]string{}, goodArgs...), extra...), &strings.Builder{}); err == nil {
			t.Errorf("%s accepted: %+v", name, cfg)
		}
	}
}

// The trap of this tool: the same suite on both legs is forwarded by RTPEngine without any decryption.
func TestSRTPPlanNotes(t *testing.T) {
	c := Config{CPS: 135, Concurrent: 6000, Hold: 45 * time.Second, Media: true, SRTP: "both", TrunkSuite: suiteSHA1_80}
	if got := strings.Join(planNotes(c), "\n"); !strings.Contains(got, "without decrypting") {
		t.Errorf("%q", got)
	}
	c.TrunkSuite = suiteSHA1_32
	if got := strings.Join(planNotes(c), "\n"); strings.Contains(got, "without decrypting") {
		t.Errorf("%q", got)
	}
}
