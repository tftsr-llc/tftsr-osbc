// SPDX-License-Identifier: AGPL-3.0-only

// Package relay talks to the media relay's control socket (the ng protocol of RTPEngine: bencoded dictionaries in UDP datagrams, each led by a
// cookie) to count and release its sessions.
package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits on what is read from the relay: it is a local process, but its answer is parsed by a service that must not be taken down by it.
const (
	maxAnswer = 16 << 20
	maxDepth  = 32
	maxItems  = 1 << 16
)

// encode writes a value as bencode: strings, int64, []any and map[string]any (keys sorted).
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := enc(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func enc(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case string:
		b.WriteString(strconv.Itoa(len(x)) + ":" + x)
	case int:
		b.WriteString("i" + strconv.Itoa(x) + "e")
	case int64:
		b.WriteString("i" + strconv.FormatInt(x, 10) + "e")
	case []any:
		b.WriteByte('l')
		for _, e := range x {
			if err := enc(b, e); err != nil {
				return err
			}
		}
		b.WriteByte('e')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('d')
		for _, k := range keys {
			b.WriteString(strconv.Itoa(len(k)) + ":" + k)
			if err := enc(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('e')
	default:
		return fmt.Errorf("relay: cannot encode %T", v)
	}
	return nil
}

// errShort says the input is a prefix of a value: more bytes may complete it (the TCP answer is read until it does).
var errShort = errors.New("relay: the answer ends too soon")

// decode reads one value from the start of in and returns the rest. It is strict about numbers (no leading zeros, no -0) and about duplicate keys; it
// accepts keys in any order (the relay does not sort them).
func decode(in []byte) (any, []byte, error) { return dec(in, 0, new(int)) }

func dec(in []byte, depth int, items *int) (any, []byte, error) {
	if depth > maxDepth {
		return nil, nil, errors.New("relay: the answer is nested too deep")
	}
	if *items++; *items > maxItems {
		return nil, nil, errors.New("relay: the answer has too many items")
	}
	if len(in) == 0 {
		return nil, nil, errShort
	}
	switch c := in[0]; {
	case c == 'i':
		end := bytes.IndexByte(in, 'e')
		if end < 0 {
			return nil, nil, errShort
		}
		s := string(in[1:end])
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != s {
			return nil, nil, fmt.Errorf("relay: %q is not a bencoded integer", s)
		}
		return n, in[end+1:], nil
	case c >= '0' && c <= '9':
		colon := bytes.IndexByte(in, ':')
		if colon < 0 && len(in) <= 9 {
			return nil, nil, errShort
		}
		if colon < 0 || colon > 9 {
			return nil, nil, errors.New("relay: a string has no length")
		}
		s := string(in[:colon])
		n, err := strconv.Atoi(s)
		if err != nil || strconv.Itoa(n) != s || n > maxAnswer {
			return nil, nil, fmt.Errorf("relay: %q is not a string length", s)
		}
		if len(in) < colon+1+n {
			return nil, nil, errShort
		}
		return string(in[colon+1 : colon+1+n]), in[colon+1+n:], nil
	case c == 'l':
		list := []any{}
		rest := in[1:]
		for {
			if len(rest) == 0 {
				return nil, nil, errShort
			}
			if rest[0] == 'e' {
				return list, rest[1:], nil
			}
			v, r, err := dec(rest, depth+1, items)
			if err != nil {
				return nil, nil, err
			}
			list, rest = append(list, v), r
		}
	case c == 'd':
		m := map[string]any{}
		rest := in[1:]
		for {
			if len(rest) == 0 {
				return nil, nil, errShort
			}
			if rest[0] == 'e' {
				return m, rest[1:], nil
			}
			k, r, err := dec(rest, depth+1, items)
			if err != nil {
				return nil, nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, nil, errors.New("relay: a key is not a string")
			}
			if _, dup := m[key]; dup {
				return nil, nil, fmt.Errorf("relay: the key %q is there twice", key)
			}
			v, r2, err := dec(r, depth+1, items)
			if err != nil {
				return nil, nil, err
			}
			m[key], rest = v, r2
		}
	}
	return nil, nil, errors.New("relay: not bencode")
}

// Client sends commands to the relay's ng socket.
type Client struct {
	Addr string // host:port, on this host
	// TCP talks to the relay's TCP control port (netstrings) instead of the UDP one. The list of sessions of a busy relay is larger than a datagram (about
	// 1500 sessions), and the relay then does not answer over UDP at all.
	TCP     bool
	Timeout time.Duration // 3 s when zero

	// Over TCP the commands share one connection (until Close, or an answer that cannot be read): a connection for each command is what set off the
	// relay's double close of control connections (docs/RTPENGINE-BUILD.md), and a run of the reaper makes a thousand commands.
	mu   sync.Mutex
	conn net.Conn
	br   *bufio.Reader
}

// Close ends the TCP connection, if there is one. The client may be used again.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drop()
}

// drop closes and forgets the TCP connection. The caller holds c.mu.
func (c *Client) drop() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn, c.br = nil, nil
	return err
}

// Check refuses an address outside the host: the ng protocol has no authentication.
func (c *Client) Check() error {
	host, _, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return fmt.Errorf("relay: the address of the relay: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("relay: the control socket of the relay must be on the loopback of this host (the protocol has no authentication)")
	}
	return nil
}

// Do sends one command and returns the answer. An answer whose result is not ok is an error holding the relay's reason.
func (c *Client) Do(ctx context.Context, cmd map[string]any) (map[string]any, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := encode(cmd)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	cookie := hex.EncodeToString(raw)
	payload := cookie + " " + string(body)
	if c.TCP {
		return c.doTCP(ctx, cookie, payload)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", c.Addr)
	if err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("relay: no answer from the relay: %w", err)
		}
		reply, ok := strings.CutPrefix(string(buf[:n]), cookie+" ")
		if !ok {
			continue // the answer to another request (a late one)
		}
		v, rest, err := decode([]byte(reply))
		if err != nil {
			return nil, err
		}
		if len(rest) != 0 {
			return nil, errors.New("relay: data after the answer")
		}
		return result(v)
	}
}

// doTCP sends one command on the shared connection, making it first if there is none. A command is never sent a second time here (a delete is not to
// be repeated blindly): a connection that fails is dropped, and the next command makes a new one.
func (c *Client) doTCP(ctx context.Context, cookie, payload string) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", c.Addr)
		if err != nil {
			return nil, fmt.Errorf("relay: %w", err)
		}
		c.conn, c.br = conn, bufio.NewReader(conn)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(dl)
	}
	// The length and colon of a netstring, and NOT its closing comma: the relay takes everything up to the next space as the next cookie, so a comma
	// would start the cookie of the following request and be echoed in front of its answer.
	if _, err := c.conn.Write([]byte(strconv.Itoa(len(payload)) + ":" + payload)); err != nil {
		_ = c.drop()
		return nil, fmt.Errorf("relay: %w", err)
	}
	v, err := readTCP(c.br, cookie)
	if err != nil {
		_ = c.drop() // what is left on the connection is not known
		return nil, err
	}
	return result(v)
}

// result checks an answer: a dictionary whose result is ok.
func result(v any) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("relay: the answer is not a dictionary")
	}
	if m["result"] != "ok" {
		reason, _ := m["error-reason"].(string)
		return nil, fmt.Errorf("relay: the relay refused the command: %s", clip(reason))
	}
	return m, nil
}

// readTCP reads the answer on the relay's TCP control port. The relay's answer starts with a number and a colon, like a netstring, but the number is
// the length of the REQUEST (this version of the relay copies it), so it says nothing about the answer: the answer is read until the bencoded
// dictionary that follows the cookie is complete.
func readTCP(br *bufio.Reader, cookie string) (any, error) {
	// a relay that frames its answers as netstrings closes them with a comma, which may arrive after the answer has been taken
	if b, err := br.Peek(1); err == nil && b[0] == ',' {
		_, _ = br.Discard(1)
	}
	digits := 0
	for { // the header: digits and a colon
		b, err := br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("relay: no answer from the relay: %w", err)
		}
		if b == ':' {
			break
		}
		if b < '0' || b > '9' || digits >= 10 {
			return nil, errors.New("relay: the answer does not start with a number and a colon")
		}
		digits++
	}
	head, err := br.Peek(len(cookie) + 1)
	if err != nil {
		return nil, fmt.Errorf("relay: no answer from the relay: %w", err)
	}
	if string(head) != cookie+" " {
		return nil, errors.New("relay: the answer is to another request")
	}
	_, _ = br.Discard(len(cookie) + 1)
	var buf []byte
	chunk := make([]byte, 32768)
	for {
		// a dictionary ends with 'e': it is only tried then (an answer that arrives in pieces is not parsed again at every piece)
		if len(buf) > 0 && buf[len(buf)-1] == 'e' || len(buf) > 0 && len(buf) > 1 && buf[len(buf)-1] == ',' {
			if v, rest, err := decode(buf); err == nil {
				// a relay that frames its answers as netstrings closes them with a comma: one is taken
				if len(rest) != 0 && string(rest) != "," {
					return nil, errors.New("relay: data after the answer")
				}
				return v, nil
			} else if !errors.Is(err, errShort) {
				return nil, err
			}
		}
		if len(buf) > maxAnswer {
			return nil, errors.New("relay: the answer is larger than this client reads")
		}
		n, err := br.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil && n == 0 {
			return nil, fmt.Errorf("relay: the answer was cut short: %w", err)
		}
	}
}

func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
