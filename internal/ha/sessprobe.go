// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// SessionProbe writes a short-lived key to the session database of the peer (docs/HA-REPLICATION.md, "Media sessions"), the way the relay of this node writes its
// sessions: with the pair's password, over the HA link. A database that cannot be reached, does not take the password or refuses the write is one the relay's sessions
// do not get to, so a failover would lose the media of calls already up. The key is in a database of its own (0, the relay uses 1), is not a session, and expires.
type SessionProbe struct {
	Addr     netip.AddrPort
	Password string
	Timeout  time.Duration // for the whole probe (2 s by default)
	// Fresh, if set, is called when the database took the write and did not have the key of the probe before: it was restarted, or no probe reached it for longer
	// than the key lives. What was written to it before is gone, or was never written. And when the probe before failed: the relay may not have written either.
	Fresh func()

	failed bool // the probe before (they are made one after the other)
}

// SessionDBPort is the port of the session database on the HA link (a test ties it to the one the renderer writes into the database's file and the firewall).
const SessionDBPort = 6379

const (
	probeKey      = "osbc-probe"
	probeKeyLife  = "60" // seconds: it is not left behind
	maxProbeReply = 512
)

// Probe says nil when the peer's database took the write, and why not otherwise (the password is never in the answer).
func (p *SessionProbe) Probe(ctx context.Context) error {
	fresh, err := p.probe(ctx)
	if err == nil && (fresh || p.failed) && p.Fresh != nil {
		p.Fresh()
	}
	p.failed = err != nil
	return err
}

func (p *SessionProbe) probe(ctx context.Context) (fresh bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", p.Addr.String())
	if err != nil {
		return false, fmt.Errorf("the database of the peer cannot be reached: %w", err)
	}
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) }) // a stop or the time cuts a read that is waiting
	defer stop()
	r := bufio.NewReaderSize(c, maxProbeReply)
	for _, cmd := range [][]string{{"AUTH", p.Password}, {"EXISTS", probeKey}, {"SET", probeKey, "1", "EX", probeKeyLife}} {
		if _, err := c.Write(respCommand(cmd)); err != nil {
			return false, fmt.Errorf("the database of the peer: %w", ctxErr(ctx, err))
		}
		line, err := readReplyLine(r)
		if err != nil {
			return false, fmt.Errorf("the database of the peer: %w", ctxErr(ctx, err))
		}
		if cmd[0] == "EXISTS" { // whatever else it answers, the write is what is asked
			fresh = line == ":0"
			continue
		}
		if line != "+OK" {
			if cmd[0] == "AUTH" { // the code only: a server that does not know AUTH may repeat its argument, which is the password
				line = strings.Fields(line + " ")[0]
			}
			return false, fmt.Errorf("the database of the peer refused %s: %s", cmd[0], clipReply(line))
		}
	}
	return fresh, nil
}

func ctxErr(ctx context.Context, err error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return err
}

func respCommand(args []string) []byte {
	b := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b = append(b, "$"+strconv.Itoa(len(a))+"\r\n"+a+"\r\n"...)
	}
	return b
}

// readReplyLine reads one line of at most maxProbeReply bytes: an answer that is longer, or not one line of the protocol, is not an answer.
func readReplyLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("the answer is too long")
	}
	if err != nil {
		return "", err
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	if s == "" || (s[0] != '+' && s[0] != '-' && s[0] != ':') {
		return "", errors.New("the answer is not one of the protocol")
	}
	return s, nil
}

// clipReply keeps what a person needs of a refusal: printable, one line, short.
func clipReply(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			continue
		}
		b.WriteRune(c)
		if b.Len() >= 120 {
			break
		}
	}
	return b.String()
}

// failuresBeforeTheAlarm is how many probes in a row must fail before the node is told: a lost packet or a database that is restarting is not an alarm.
const failuresBeforeTheAlarm = 3

// sessionProbeEvery is how often the peer's database is probed.
const sessionProbeEvery = 15 * time.Second

// keepSessions probes until ctx is done and tells set what it found: true at every success, false (with the reason) from the third failure in a row on.
func keepSessions(ctx context.Context, probe func(context.Context) error, every time.Duration, set func(ok bool, why string)) {
	t := time.NewTicker(every)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if ctx.Err() != nil {
			return // select chooses at random when a tick and the stop are both ready
		}
		err := probe(ctx)
		if ctx.Err() != nil {
			return // a probe cut short by the stop says nothing about the database
		}
		if err == nil {
			fails = 0
			set(true, "")
			continue
		}
		fails++
		if fails >= failuresBeforeTheAlarm {
			set(false, err.Error())
		}
	}
}
