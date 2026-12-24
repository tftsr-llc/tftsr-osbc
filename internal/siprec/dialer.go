// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Media is the media relay's side of a recording.
type Media interface {
	Subscribe(ctx context.Context, callID string, fromTags []string) (Subscription, error)
	Answer(ctx context.Context, callID, tag, sdp string) error
	Unsubscribe(ctx context.Context, callID, tag string) error
}

// UDPDialer opens recording sessions over UDP. (TCP and TLS are the same exchange over a stream; the dialer for them is a separate type.)
type UDPDialer struct {
	Media Media
	// Local is the address the dialer sends from and listens on for the answers.
	Local string
	// FromURI is the SBC's own URI in the INVITE.
	FromURI string
	// URI gives the request URI for a server address.
	URI func(server string) string
	// Timeout bounds the wait for the final answer (default 8 s).
	Timeout time.Duration
	// Logf writes to the journal. Nil writes nothing.
	Logf func(format string, args ...any)
}

func token(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type reply struct {
	status int
	h      textproto.MIMEHeader
	body   string
}

func parseReply(b []byte) (reply, error) {
	br := bufio.NewReader(strings.NewReader(string(b)))
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return reply{}, err
	}
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "SIP/2.0" {
		return reply{}, errors.New("not a SIP answer")
	}
	code, err := strconv.Atoi(f[1])
	if err != nil {
		return reply{}, err
	}
	h, err := tp.ReadMIMEHeader()
	if err != nil && !errors.Is(err, io.EOF) {
		return reply{}, err
	}
	body, _ := io.ReadAll(br)
	return reply{status: code, h: h, body: string(body)}, nil
}

// labelled adds an a=label line to each media section the relay's SDP does not label, numbered from 1 in the order of the media lines. The line goes last in its
// section (RFC 4566 puts the attributes after the connection and bandwidth lines). It returns the SDP and the number of media sections.
func labelled(sdp string) (string, int) {
	lines := strings.Split(strings.ReplaceAll(sdp, "\r\n", "\n"), "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var out []string
	n := 0
	section := -1 // where the lines of the current media section start in out
	has := false
	closeSection := func() {
		if section >= 0 && !has {
			out = append(out, "a=label:"+strconv.Itoa(n))
		}
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "m=") {
			closeSection()
			n++
			section, has = len(out), false
		}
		if strings.HasPrefix(l, "a=label:") {
			has = true
		}
		out = append(out, l)
	}
	closeSection()
	return strings.Join(out, "\r\n") + "\r\n", n
}

// checkAnswer holds the recording server's SDP to what the SBC sent: as many media sections, every address the one the server signalled from (so the relay is
// never told to send the media to a third party), and no ICE candidates.
func checkAnswer(offer, answer string, signal net.IP) error {
	count := func(sdp string) int {
		n := 0
		for _, l := range strings.Split(sdp, "\n") {
			if strings.HasPrefix(l, "m=") {
				n++
			}
		}
		return n
	}
	if got, want := count(answer), count(offer); got != want {
		return fmt.Errorf("siprec: the answer has %d media sections, the offer %d", got, want)
	}
	seen := 0
	for _, l := range strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "a=candidate"):
			return errors.New("siprec: the answer offers ICE candidates")
		case strings.HasPrefix(l, "a=rtcp:"):
			// RFC 3605: "a=rtcp:port [IN IP4 address]" names another address for the RTCP, which the relay would send to
			if f := strings.Fields(strings.TrimPrefix(l, "a=rtcp:")); len(f) > 1 {
				if len(f) < 4 || f[1] != "IN" {
					return errors.New("siprec: the answer has an rtcp line that is not understood")
				}
				if ip := net.ParseIP(f[3]); ip == nil || !ip.Equal(signal) {
					return fmt.Errorf("siprec: the answer sends the rtcp to %q, not to the server it came from", f[3])
				}
			}
		case strings.HasPrefix(l, "c="):
			f := strings.Fields(strings.TrimPrefix(l, "c="))
			if len(f) < 3 || f[0] != "IN" {
				return errors.New("siprec: the answer has a connection line that is not understood")
			}
			addr, _, _ := strings.Cut(f[2], "/")
			ip := net.ParseIP(addr)
			if ip == nil || !ip.Equal(signal) {
				return fmt.Errorf("siprec: the answer sends the media to %q, not to the server it came from", addr)
			}
			seen++
		}
	}
	if seen == 0 {
		return errors.New("siprec: the answer has no connection address")
	}
	return nil
}

// Start subscribes to the call's media, sends the recording server the INVITE, and returns the recording once the server has answered 2xx.
func (d *UDPDialer) Start(ctx context.Context, server string, s Session) (Recording, error) {
	to := d.Timeout
	if to <= 0 {
		to = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	sub, err := d.Media.Subscribe(ctx, s.CallID, []string{s.FromTag, s.ToTag})
	if err != nil {
		return nil, err
	}
	fail := func(e error) (Recording, error) {
		uctx, ucancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer ucancel()
		_ = d.Media.Unsubscribe(uctx, s.CallID, sub.Tag)
		return nil, e
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", d.Local)
	if err != nil {
		return fail(err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = pc.Close()
		}
	}()
	dst, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return fail(err)
	}
	local := pc.LocalAddr().String()
	offer, streams := labelled(sub.SDP)
	s = withStreams(s, streams)
	meta, err := BuildMetadata(s)
	if err != nil {
		return fail(err)
	}
	inv := Invite{RequestURI: d.URI(server), From: d.FromURI, FromTag: token(6), To: d.URI(server), CallID: token(12) + "@siprec", CSeq: 1,
		Branch: "z9hG4bK" + token(6), Via: local, Transport: "UDP", Contact: "sip:siprec@" + local, SDP: offer, Metadata: meta}
	msg, err := BuildInvite(inv)
	if err != nil {
		return fail(err)
	}
	final, err := exchange(ctx, pc, dst, msg, inv.CallID, "INVITE")
	if err != nil {
		return fail(err)
	}
	if final.status < 200 || final.status > 299 {
		// the answer to an INVITE that is not a 2xx is acknowledged, or the server repeats it until its timer ends (RFC 3261 17.1.1.3)
		if ack, aerr := (Dialog{RequestURI: inv.RequestURI, From: inv.From, FromTag: inv.FromTag, To: inv.To, ToTag: toTagOf(final), CallID: inv.CallID, Via: local, Transport: "UDP", Branch: inv.Branch}).Ack(1); aerr == nil {
			_, _ = pc.WriteTo(ack, dst)
		}
		return fail(fmt.Errorf("siprec: the recording server answered %d", final.status))
	}
	toTag := toTagOf(final)
	if toTag == "" {
		return fail(errors.New("siprec: the 200 has no To tag"))
	}
	contact := strings.TrimSuffix(strings.TrimPrefix(strings.SplitN(final.h.Get("Contact"), ";", 2)[0], "<"), ">")
	if contact == "" || !safe(contact) {
		contact = inv.RequestURI
	}
	dlg := Dialog{RequestURI: contact, From: inv.From, FromTag: inv.FromTag, To: inv.To, ToTag: toTag, CallID: inv.CallID, Via: local, Transport: "UDP", Branch: "z9hG4bK" + token(6)}
	// the server answered: from here a failure ends its session as well as the copy of the media
	endSession := func() {
		bye, _ := dlg.Bye(2)
		_, _ = pc.WriteTo(bye, dst)
	}
	if err := checkAnswer(offer, final.body, dst.IP); err != nil {
		endSession()
		return fail(err)
	}
	if err := d.Media.Answer(ctx, s.CallID, sub.Tag, final.body); err != nil {
		endSession()
		return fail(err)
	}
	ack, err := Dialog{RequestURI: contact, From: inv.From, FromTag: inv.FromTag, To: inv.To, ToTag: toTag, CallID: inv.CallID, Via: local, Transport: "UDP", Branch: "z9hG4bK" + token(6)}.Ack(1)
	if err != nil {
		endSession()
		return fail(err)
	}
	if _, err := pc.WriteTo(ack, dst); err != nil {
		endSession()
		return fail(err)
	}
	ok = true
	r := &udpRecording{server: server, pc: pc, dst: dst, dlg: dlg, media: d.Media, logf: d.Logf, callID: s.CallID, tag: sub.Tag, lost: make(chan struct{}), watching: make(chan struct{})}
	_ = pc.SetReadDeadline(time.Time{}) // before the reader starts: End's deadline must come after it
	go r.watch()                        //nolint:gosec,contextcheck // the reader outlives the context of Start: it ends with the recording
	return r, nil
}

func toTagOf(r reply) string {
	if _, after, found := strings.Cut(r.h.Get("To"), "tag="); found {
		tag, _, _ := strings.Cut(after, ";")
		return strings.Trim(tag, ">")
	}
	return ""
}

// withStreams says what the metadata declares for the n media sections of the subscription: the relay lists the media of the caller's tag first and then those
// of the callee's, so the first half is sent by the first participant and the rest by the second (one section: the caller's).
func withStreams(s Session, n int) Session {
	if n < 1 || len(s.Participants) < 2 {
		return s
	}
	s.Streams = nil
	for i := 0; i < n; i++ {
		p := s.Participants[min(i*2/n, 1)]
		s.Streams = append(s.Streams, Stream{ID: "s" + strconv.Itoa(i+1), Label: strconv.Itoa(i + 1), Sender: p.ID})
	}
	return s
}

// exchange sends a request and waits for its final answer, repeating the request at 500 ms, 1 s, 2 s, ... (RFC 3261 timer T1) until the context ends.
func exchange(ctx context.Context, pc net.PacketConn, dst *net.UDPAddr, msg []byte, callID, method string) (reply, error) {
	buf := make([]byte, 65536)
	wait := 500 * time.Millisecond
	for {
		if _, err := pc.WriteTo(msg, dst); err != nil {
			return reply{}, err
		}
		until := time.Now().Add(wait)
		if dl, ok := ctx.Deadline(); ok && dl.Before(until) {
			until = dl
		}
		for {
			_ = pc.SetReadDeadline(until)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				return reply{}, err
			}
			if fa, ok := from.(*net.UDPAddr); !ok || !fa.IP.Equal(dst.IP) || fa.Port != dst.Port {
				continue // an answer is from the server it was sent to
			}
			r, err := parseReply(buf[:n])
			if err != nil || r.h.Get("Call-ID") != callID || !strings.HasSuffix(r.h.Get("CSeq"), " "+method) {
				continue
			}
			if r.status >= 200 {
				return r, nil
			}
		}
		if dl, ok := ctx.Deadline(); ctx.Err() != nil || ok && !time.Now().Before(dl) {
			return reply{}, errors.New("siprec: the recording server did not answer in time")
		}
		if wait < 4*time.Second {
			wait *= 2
		}
	}
}

type udpRecording struct {
	server   string
	pc       net.PacketConn
	dst      *net.UDPAddr
	dlg      Dialog
	media    Media
	callID   string
	tag      string
	logf     func(format string, args ...any)
	refused  sync.Once // the first request that was refused is in the journal
	once     sync.Once
	err      error
	lost     chan struct{}
	lostOnce sync.Once
	stopping atomic.Bool
	watching chan struct{} // closed when the reader has ended
}

func (r *udpRecording) Server() string { return r.server }

// Lost is closed when the server ended the session (its BYE).
func (r *udpRecording) Lost() <-chan struct{} { return r.lost }

// watch answers what the server sends in the session: its BYE ends the recording (the copy of the media is stopped), an OPTIONS is answered, anything else
// refused. Only a message of the session's own Call-ID, from the server it was sent to, is taken.
func (r *udpRecording) watch() {
	defer close(r.watching)
	buf := make([]byte, 65536)
	for {
		n, from, err := r.pc.ReadFrom(buf)
		if err != nil {
			if r.stopping.Load() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if fa, ok := from.(*net.UDPAddr); !ok || !fa.IP.Equal(r.dst.IP) || fa.Port != r.dst.Port {
			continue
		}
		method, h, ok := parseRequest(buf[:n])
		if !ok || h.Get("Call-ID") != r.dlg.CallID {
			continue
		}
		code := "200 OK"
		switch method {
		case "BYE", "OPTIONS":
		default:
			code = "488 Not Acceptable Here"
			r.refused.Do(func() { sayRefused(r.logf, method, r.server, r.callID) })
		}
		resp := "SIP/2.0 " + code + "\r\n"
		for _, name := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
			for _, v := range h.Values(name) {
				if safe(v) {
					resp += name + ": " + v + "\r\n"
				}
			}
		}
		_, _ = r.pc.WriteTo([]byte(resp+"Content-Length: 0\r\n\r\n"), r.dst)
		if method == "BYE" {
			r.lostOnce.Do(func() { close(r.lost) })
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			_ = r.media.Unsubscribe(ctx, r.callID, r.tag)
			cancel()
			return
		}
	}
}

// sayRefused writes that a request of the recording server was refused: one that wants its media elsewhere goes on getting it where its first answer said, and
// nothing else tells that it gets none.
func sayRefused(logf func(format string, args ...any), method, server, callID string) {
	if logf != nil {
		logf("the recording server %s sent %s in the recording of the call %s: refused (488), the media goes where its first answer said; if it has moved, the call is no longer recorded", server, clean(method), callID)
	}
}

func parseRequest(b []byte) (string, textproto.MIMEHeader, bool) {
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(string(b))))
	line, err := tp.ReadLine()
	if err != nil {
		return "", nil, false
	}
	f := strings.Fields(line)
	if len(f) != 3 || f[2] != "SIP/2.0" {
		return "", nil, false
	}
	h, err := tp.ReadMIMEHeader()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", nil, false
	}
	return f[0], h, true
}

// End sends the BYE, waits for its answer (a few seconds at most), and stops the copy of the media. It is safe to call twice. When the server ended the session
// itself there is nothing more to send.
func (r *udpRecording) End() error {
	r.once.Do(func() {
		r.stopping.Store(true)
		_ = r.pc.SetReadDeadline(time.Now()) // the reader stops reading
		<-r.watching
		defer func() { _ = r.pc.Close() }()
		select {
		case <-r.lost:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = r.media.Unsubscribe(ctx, r.callID, r.tag)
		pc := r.pc
		if hasLeft(r.media) {
			// the address the session was made from is the other node's now: nothing can be sent from it, and no answer comes to it
			if pc, r.dlg.Via, r.err = ownSocket(r.dst); r.err != nil {
				return
			}
			defer func() { _ = pc.Close() }()
		}
		bye, err := r.dlg.Bye(2)
		if err != nil {
			r.err = err
			return
		}
		if _, err := exchange(ctx, pc, r.dst, bye, r.dlg.CallID, "BYE"); err != nil {
			r.err = err
		}
	})
	return r.err
}

// hasLeft says whether the node has given its role up (Subscriber.Left).
func hasLeft(m Media) bool {
	l, ok := m.(interface{ HasLeft() bool })
	return ok && l.HasLeft()
}

// ownSocket opens a socket at the address the host itself has towards dst.
func ownSocket(dst *net.UDPAddr) (net.PacketConn, string, error) {
	c, err := net.DialUDP("udp", nil, dst)
	if err != nil {
		return nil, "", err
	}
	la, _ := c.LocalAddr().(*net.UDPAddr)
	_ = c.Close()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: la.IP, Zone: la.Zone})
	if err != nil {
		return nil, "", err
	}
	return pc, pc.LocalAddr().String(), nil
}
