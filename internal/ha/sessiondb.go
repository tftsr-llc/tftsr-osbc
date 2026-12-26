// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// sessionDB is a connection to a session database (this node's or the peer's).
type sessionDB struct {
	c    net.Conn
	r    *bufio.Reader
	stop func() bool
}

const (
	maxDBValue = 8 << 20 // the largest value the database takes (proto-max-bulk-len)
	maxDBItems = 200000
)

// dialDB opens a connection that ends with ctx, which must have a deadline.
func dialDB(ctx context.Context, addr netip.AddrPort, password string) (*sessionDB, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, fmt.Errorf("the session database cannot be reached: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	db := &sessionDB{c: c, r: bufio.NewReader(c), stop: context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })}
	if _, err := db.do("AUTH", password); err != nil {
		db.close()
		return nil, errors.New("the session database does not take the password") // its answer may repeat the password
	}
	return db, nil
}

func (db *sessionDB) close() {
	db.stop()
	_ = db.c.Close()
}

// do sends a command and returns the answer: a string, an int64, nil or a []any of them.
func (db *sessionDB) do(args ...string) (any, error) {
	if _, err := db.c.Write(respCommand(args)); err != nil {
		return nil, fmt.Errorf("the session database: %w", err)
	}
	items := maxDBItems
	v, err := readReply(db.r, 0, &items)
	if err != nil {
		return nil, fmt.Errorf("the session database: %s: %w", args[0], err)
	}
	return v, nil
}

// get is the value of a key, and whether there is one.
func (db *sessionDB) get(key string) (string, bool, error) {
	v, err := db.do("GET", key)
	s, ok := v.(string)
	return s, ok, err
}

var errDBProtocol = errors.New("the answer is not one of the protocol")

// readReply reads one answer of the protocol, with a bound on what is taken of it.
func readReply(r *bufio.Reader, depth int, items *int) (any, error) {
	if *items--; *items < 0 || depth > 4 {
		return nil, errDBProtocol
	}
	line, err := r.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	s := strings.TrimRight(string(line), "\r\n")
	if s == "" {
		return nil, errDBProtocol
	}
	switch kind, rest := s[0], s[1:]; kind {
	case '+':
		return rest, nil
	case '-':
		return nil, errors.New(clipReply(rest))
	case ':':
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			return nil, errDBProtocol
		}
		return n, nil
	case '$', '*':
		n, err := strconv.Atoi(rest)
		if err != nil || n < -1 || n > maxDBValue {
			return nil, errDBProtocol
		}
		if n == -1 {
			return nil, nil
		}
		if kind == '$' {
			b := make([]byte, n+2)
			if _, err := io.ReadFull(r, b); err != nil {
				return nil, err
			}
			return string(b[:n]), nil
		}
		if n > *items {
			return nil, errDBProtocol
		}
		out := make([]any, 0, n)
		for range n {
			v, err := readReply(r, depth+1, items)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	return nil, errDBProtocol
}

// keys are all keys of the selected database.
func (db *sessionDB) keys() ([]string, error) {
	var out []string
	for cursor, rounds := "0", 0; ; rounds++ {
		v, err := db.do("SCAN", cursor, "COUNT", "1000")
		if err != nil {
			return nil, err
		}
		a, _ := v.([]any)
		if len(a) != 2 || rounds > maxDBItems {
			return nil, errDBProtocol
		}
		cursor, _ = a[0].(string)
		ks, _ := a[1].([]any)
		for _, k := range ks {
			if s, ok := k.(string); ok {
				out = append(out, s)
			}
		}
		if cursor == "0" {
			return out, nil
		}
		if cursor == "" || len(out) > maxDBItems {
			return nil, errDBProtocol
		}
	}
}

// writeAgain writes a key with the value it has, so that the relay that listens to the database loads it once more. A write or a delete of the peer in the meantime
// wins. It returns the value, and whether there is one.
func (db *sessionDB) writeAgain(key string) (string, bool, error) {
	if _, err := db.do("WATCH", key); err != nil {
		return "", false, err
	}
	val, ok, err := db.get(key)
	if err != nil {
		return "", false, err
	}
	if !ok {
		_, err = db.do("UNWATCH")
		return "", false, err
	}
	if _, err := db.do("MULTI"); err != nil {
		return "", false, err
	}
	if _, err := db.do("SET", key, val, "XX", "KEEPTTL"); err != nil {
		return "", false, err
	}
	_, err = db.do("EXEC")
	return val, true, err
}
