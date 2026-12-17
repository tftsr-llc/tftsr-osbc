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

// labelled adds a=label lines the relay's SDP lacks, numbered from 1 in the order of the media lines, and marks the streams send-only.
func labelled(sdp string) string {
	var out []string
	n := 0
	lines := strings.Split(strings.ReplaceAll(sdp, "\r\n", "\n"), "\n")
	for i, l := range lines {
		if l == "" && i == len(lines)-1 {
			continue
		}
		out = append(out, l)
		if strings.HasPrefix(l, "m=") {
			n++
			has := false
			for _, nx := range lines[i+1:] {
				if strings.HasPrefix(nx, "m=") {
					break
				}
				if strings.HasPrefix(nx, "a=label:") {
					has = true
				}
			}
			if !has {
				out = append(out, "a=label:"+strconv.Itoa(n))
			}
		}
	}
	return strings.Join(out, "\r\n") + "\r\n"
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
	meta, err := BuildMetadata(s)
	if err != nil {
		return fail(err)
	}
	inv := Invite{RequestURI: d.URI(server), From: d.FromURI, FromTag: token(6), To: d.URI(server), CallID: token(12) + "@siprec", CSeq: 1,
		Branch: "z9hG4bK" + token(6), Via: local, Transport: "UDP", Contact: "sip:siprec@" + local, SDP: labelled(sub.SDP), Metadata: meta}
	msg, err := BuildInvite(inv)
	if err != nil {
		return fail(err)
	}
	final, err := exchange(ctx, pc, dst, msg, inv.CallID, "INVITE")
	if err != nil {
		return fail(err)
	}
	if final.status < 200 || final.status > 299 {
		return fail(fmt.Errorf("siprec: the recording server answered %d", final.status))
	}
	toTag := ""
	if _, after, found := strings.Cut(final.h.Get("To"), "tag="); found {
		toTag, _, _ = strings.Cut(after, ";")
		toTag = strings.Trim(toTag, ">")
	}
	if toTag == "" {
		return fail(errors.New("siprec: the 200 has no To tag"))
	}
	contact := strings.TrimSuffix(strings.TrimPrefix(strings.SplitN(final.h.Get("Contact"), ";", 2)[0], "<"), ">")
	if contact == "" || !safe(contact) {
		contact = inv.RequestURI
	}
	dlg := Dialog{RequestURI: contact, From: inv.From, FromTag: inv.FromTag, To: inv.To, ToTag: toTag, CallID: inv.CallID, Via: local, Transport: "UDP", Branch: "z9hG4bK" + token(6)}
	if err := d.Media.Answer(ctx, s.CallID, sub.Tag, final.body); err != nil {
		bye, _ := dlg.Bye(2)
		_, _ = pc.WriteTo(bye, dst)
		return fail(err)
	}
	ack, err := Dialog{RequestURI: contact, From: inv.From, FromTag: inv.FromTag, To: inv.To, ToTag: toTag, CallID: inv.CallID, Via: local, Transport: "UDP", Branch: "z9hG4bK" + token(6)}.Ack(1)
	if err != nil {
		return fail(err)
	}
	if _, err := pc.WriteTo(ack, dst); err != nil {
		return fail(err)
	}
	ok = true
	return &udpRecording{server: server, pc: pc, dst: dst, dlg: dlg, media: d.Media, callID: s.CallID, tag: sub.Tag}, nil
}

// exchange sends a request and waits for its final answer, repeating the request at 500 ms, 1 s, 2 s, ... (RFC 3261 timer T1) until the context ends.
func exchange(ctx context.Context, pc net.PacketConn, dst net.Addr, msg []byte, callID, method string) (reply, error) {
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
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				return reply{}, err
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
	server string
	pc     net.PacketConn
	dst    net.Addr
	dlg    Dialog
	media  Media
	callID string
	tag    string
	once   sync.Once
	err    error
}

func (r *udpRecording) Server() string { return r.server }

// End sends the BYE, waits for its answer (a few seconds at most), and stops the copy of the media. It is safe to call twice.
func (r *udpRecording) End() error {
	r.once.Do(func() {
		defer func() { _ = r.pc.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = r.media.Unsubscribe(ctx, r.callID, r.tag)
		bye, err := r.dlg.Bye(2)
		if err != nil {
			r.err = err
			return
		}
		if _, err := exchange(ctx, r.pc, r.dst, bye, r.dlg.CallID, "BYE"); err != nil {
			r.err = err
		}
	})
	return r.err
}
