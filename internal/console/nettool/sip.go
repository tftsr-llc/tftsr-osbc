// SPDX-License-Identifier: AGPL-3.0-only

package nettool

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func token() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // it cannot fail
	return hex.EncodeToString(b)
}

func localOf(c net.Conn) string { return c.LocalAddr().String() }

// options is one SIP OPTIONS: a request that asks what the far end can do, and that is no call. Max-Forwards 1 keeps it from going further. The Call-ID tells its answer.
func options(transport, local string, to netip.Addr, port int) (msg []byte, id string) {
	id = "osbc-check-" + token()
	uri := fmt.Sprintf("sip:%s;transport=%s", net.JoinHostPort(to.String(), strconv.Itoa(port)), transport)
	return []byte("OPTIONS " + uri + " SIP/2.0\r\n" +
		"Via: SIP/2.0/" + strings.ToUpper(transport) + " " + local + ";branch=z9hG4bK" + token() + ";rport\r\n" +
		"Max-Forwards: 1\r\n" +
		"From: <sip:osbc-check@invalid.invalid>;tag=" + token() + "\r\n" +
		"To: <" + uri + ">\r\n" +
		"Call-ID: " + id + "\r\n" +
		"CSeq: 1 OPTIONS\r\n" +
		"Contact: <sip:osbc-check@" + local + ";transport=" + transport + ">\r\n" +
		"Accept: application/sdp\r\n" +
		"Content-Length: 0\r\n\r\n"), id
}

var statusRe = regexp.MustCompile(`^SIP/2\.0 ([1-6][0-9][0-9]) ?([^\r\n]*)`)

// status reads what came back.
func status(m string) string {
	f := statusRe.FindStringSubmatch(m)
	if f == nil {
		return "something came back that is not SIP: " + safe(m)
	}
	return fmt.Sprintf("SIP answer %s %s", f[1], safe(f[2]))
}

// provisional says that the far end only says that it is at work (100 Trying): the answer is still to come.
func provisional(m string) bool { return strings.HasPrefix(m, "SIP/2.0 1") }

var callIDRe = regexp.MustCompile(`(?im)^(?:call-id|i)[ \t]*:[ \t]*(\S+)\r?$`)

func callID(m string) string {
	head, _, _ := strings.Cut(m, "\r\n\r\n")
	if f := callIDRe.FindStringSubmatch(head); f != nil {
		return f[1]
	}
	return ""
}

var lengthRe = regexp.MustCompile(`(?im)^(?:content-length|l)[ \t]*:[ \t]*([0-9]{1,5})[ \t]*\r?$`)

// message reads the headers of one message of a connection, and leaves its body behind.
func message(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		l, err := r.ReadString('\n')
		b.WriteString(l)
		if err != nil {
			if b.Len() == 0 {
				return "", err
			}
			return b.String(), nil
		}
		if strings.TrimSpace(l) == "" {
			break
		}
	}
	if f := lengthRe.FindStringSubmatch(b.String()); f != nil {
		n, _ := strconv.Atoi(f[1])
		_, _ = r.Discard(n)
	}
	return b.String(), nil
}

// options over a connection.
func (t *tool) options(c net.Conn, transport string, to netip.Addr, port int) {
	msg, id := options(transport, localOf(c), to, port)
	start := time.Now()
	_ = c.SetDeadline(start.Add(2 * t.wait))
	if _, err := c.Write(msg); err != nil {
		t.say("  SIP: %s", why(err))
		return
	}
	r := bufio.NewReader(io.LimitReader(c, 256<<10))
	before := ""
	for {
		m, err := message(r)
		switch {
		case err != nil && before != "":
			t.say("  %s, and no answer after it: %s", before, why(err))
			return
		case err != nil:
			t.say("  SIP: %s", why(err))
			if remote(err) {
				t.say(noClientCert)
			}
			return
		case statusRe.MatchString(m) && callID(m) != id:
			before = status(m) + " (it does not belong to this request)"
		case provisional(m):
			before = status(m)
		default:
			t.say("  %s, after %s", status(m), ms(time.Since(start)))
			return
		}
	}
}

func (t *tool) sipCheck(ctx context.Context) error {
	to, err := t.reach(ctx)
	if err != nil {
		return err
	}
	if t.Transport == "" {
		t.Transport = "udp"
	}
	if t.Port == 0 {
		t.Port = 5060
		if t.Transport == "tls" {
			t.Port = 5061
		}
	}
	t.SIP = true
	at := net.JoinHostPort(to.String(), strconv.Itoa(t.Port))
	from := ""
	if t.From != "" {
		from = " from " + t.From
	}
	t.say("One OPTIONS to %s by %s%s. It leaves from a port of its own and not from the SIP port of the SBC, which the signalling service has: a far end that filters by port can answer differently.", at, t.Transport, from)
	if t.Transport == "udp" {
		if err := t.spare(ctx, to, []int{t.Port}); err != nil {
			return err
		}
		what, reply, took, err := t.udp(ctx, to, t.Port)
		if err != nil {
			return err
		}
		if what == udpAnswers {
			t.say("  %s, after %s", reply, ms(took))
			return nil
		}
		t.say("  %s", what)
		if reply != "" {
			t.say("  %s", reply)
		}
		return nil
	}
	c, err := t.dialer("tcp").DialContext(ctx, "tcp", at)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errors.New(why(err))
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if t.Transport == "tls" {
		s, err := t.secure(ctx, c)
		if err != nil || s == nil {
			return err
		}
		c = s
	}
	t.options(c, t.Transport, to, t.Port)
	return ctx.Err()
}
