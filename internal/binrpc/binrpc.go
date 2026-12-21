// SPDX-License-Identifier: AGPL-3.0-only

// Package binrpc is a client of the control socket of the signalling service (Kamailio's ctl module, src/modules/ctl/binrpc.h). The
// shipped tool kamcmd reads 128 KB of a reply and no more, which is a few hundred to a thousand calls; this reads a listing of any
// number of them, and gives values, so that nothing a caller sent can be taken for the shape of a reply.
package binrpc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"
)

// MaxReply is what the signalling service is configured to send at most (binrpc_max_body_size).
const MaxReply = 16 << 20

// maxDepth bounds structs and arrays inside each other; a listing of dialogs has two.
const maxDepth = 16

const (
	typeInt    = 0
	typeStr    = 1
	typeDouble = 2
	typeStruct = 3
	typeArray  = 4
	typeName   = 5 // the name of a value of a struct
	typeBytes  = 6

	kindRequest = 0
	kindReply   = 1
	kindFault   = 3

	magic = 0xA1 // 0xA, version 1
)

var errBroken = errors.New("binrpc: the reply is not whole or not well formed")

// Struct is a record of values; the name is empty for the items of an array that was inside it.
type Struct []Member

// Member is one named value of a Struct.
type Member struct {
	Name  string
	Value any
}

// Fault is the service's refusal of a command.
type Fault struct {
	Code   int
	Reason string
}

func (f *Fault) Error() string { return fmt.Sprintf("binrpc: refused: %d %s", f.Code, f.Reason) }

func (s Struct) value(name string) any {
	for _, m := range s {
		if m.Name == name {
			return m.Value
		}
	}
	return nil
}

// Int gives a number of the struct, 0 when it has none of that name.
func (s Struct) Int(name string) int64 { n, _ := s.value(name).(int64); return n }

// String gives a text of the struct, empty when it has none of that name.
func (s Struct) String(name string) string { v, _ := s.value(name).(string); return v }

// Struct gives a struct inside the struct, nil when it has none of that name.
func (s Struct) Struct(name string) Struct { v, _ := s.value(name).(Struct); return v }

// Call runs one command on the control socket at path and gives the values of its reply. An argument is a string or an int.
func Call(path string, timeout time.Duration, method string, args ...any) ([]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", strings.TrimPrefix(path, "unix:")) // kamcmd's way of naming the socket is the one the programs of the SBC keep
	if err != nil {
		return nil, fmt.Errorf("binrpc: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("binrpc: %w", err)
	}
	return roundTrip(conn, MaxReply, method, args...)
}

// RPC runs a command of the signalling service.
type RPC func(method string, args ...any) ([]any, error)

// Socket is the RPC of the control socket at path, with a limit on each command.
func Socket(path string, timeout time.Duration) RPC {
	return func(method string, args ...any) ([]any, error) { return Call(path, timeout, method, args...) }
}

// Do runs one command over a connection that is already open to the control socket.
func Do(conn io.ReadWriter, method string, args ...any) ([]any, error) {
	return roundTrip(conn, MaxReply, method, args...)
}

func roundTrip(conn io.ReadWriter, maxReply int, method string, args ...any) ([]any, error) {
	body := appendString(nil, method)
	for _, a := range args {
		switch v := a.(type) {
		case string:
			body = appendString(body, v)
		case int:
			if v < math.MinInt32 || v > math.MaxInt32 {
				return nil, errors.New("binrpc: a number out of range")
			}
			body = appendInt(body, typeInt, int32(v))
		default:
			return nil, fmt.Errorf("binrpc: an argument of type %T", a)
		}
	}
	if len(body) > maxReply {
		return nil, errors.New("binrpc: the request is too long")
	}
	var cookie [4]byte
	if _, err := rand.Read(cookie[:]); err != nil {
		return nil, err
	}
	head := []byte{magic, kindRequest<<4 | 3<<2 | 3}
	head = binary.BigEndian.AppendUint32(head, uint32(len(body))) //nolint:gosec // bounded above
	head = append(head, cookie[:]...)
	if _, err := conn.Write(append(head, body...)); err != nil {
		return nil, fmt.Errorf("binrpc: %w", err)
	}

	var fixed [2]byte
	if _, err := io.ReadFull(conn, fixed[:]); err != nil {
		return nil, fmt.Errorf("binrpc: %w", err)
	}
	if fixed[0] != magic {
		return nil, errBroken
	}
	kind, lenLen, cookieLen := fixed[1]>>4, int(fixed[1]>>2&3)+1, int(fixed[1]&3)+1
	rest := make([]byte, lenLen+cookieLen)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return nil, fmt.Errorf("binrpc: %w", err)
	}
	n := number(rest[:lenLen])
	if number(rest[lenLen:]) != number(cookie[:]) {
		return nil, errors.New("binrpc: the reply is to another request")
	}
	if n > uint64(maxReply) { //nolint:gosec // a positive limit
		return nil, fmt.Errorf("binrpc: the reply is longer than %d bytes", maxReply)
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("binrpc: %w", err)
	}
	values, err := decode(reply)
	if err != nil {
		return nil, err
	}
	switch kind {
	case kindReply:
		return values, nil
	case kindFault:
		f := &Fault{}
		if len(values) > 0 {
			code, _ := values[0].(int64)
			f.Code = int(code)
		}
		if len(values) > 1 {
			f.Reason, _ = values[1].(string)
		}
		return nil, f
	}
	return nil, errBroken
}

func number(b []byte) uint64 {
	n := uint64(0)
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n
}

// appendInt writes a record of a number: its length in the high nibble, then the bytes that are not leading zeros.
func appendInt(b []byte, kind byte, v int32) []byte {
	u := uint32(v) //nolint:gosec // the bytes of the number, negative ones in full
	size := 0
	for x := u; x != 0; x >>= 8 {
		size++
	}
	b = append(b, byte(size<<4)|kind) //nolint:gosec // 0 to 4
	for i := size - 1; i >= 0; i-- {
		b = append(b, byte(u>>(8*i))) //nolint:gosec // one byte of it
	}
	return b
}

// appendString writes a text with its closing 0. Its length is in the high nibble, or, from 8 on, in the bytes that follow.
func appendString(b []byte, s string) []byte {
	n := len(s) + 1
	if n < 8 {
		b = append(b, byte(n<<4)|typeStr) //nolint:gosec // below 8
	} else {
		var l []byte
		for x := n; x != 0; x >>= 8 {
			l = append([]byte{byte(x)}, l...) //nolint:gosec // one byte of it
		}
		b = append(append(b, byte((8|len(l))<<4)|typeStr), l...) //nolint:gosec // at most 4 bytes of length
	}
	return append(append(b, s...), 0)
}

// record is one tag of a reply: its type, its content, and whether it closes a struct or an array.
type record struct {
	kind    byte
	content []byte
	end     bool
}

func next(b []byte) (record, []byte, error) {
	if len(b) == 0 {
		return record{}, nil, errBroken
	}
	r := record{kind: b[0] & 0xf}
	n := int(b[0] >> 4)
	b = b[1:]
	if r.kind != typeDouble && n&8 != 0 {
		ll := n & 7
		if ll > 4 || ll > len(b) {
			return record{}, nil, errBroken
		}
		if (r.kind == typeStruct || r.kind == typeArray) && ll == 0 {
			r.end = true
		}
		long := number(b[:ll])
		b = b[ll:]
		if long > uint64(len(b)) {
			return record{}, nil, errBroken
		}
		n = int(long) //nolint:gosec // not above len(b)
	}
	if n > len(b) {
		return record{}, nil, errBroken
	}
	r.content = b[:n]
	return r, b[n:], nil
}

// value reads the value that starts with r.
func value(r record, b []byte, depth int) (any, []byte, error) {
	switch r.kind {
	case typeInt:
		if len(r.content) > 8 {
			return nil, nil, errBroken
		}
		if len(r.content) <= 4 {
			return int64(int32(number(r.content))), b, nil //nolint:gosec // a 32 bit number as it was sent
		}
		return int64(number(r.content)), b, nil //nolint:gosec // a 64 bit number as it was sent
	case typeDouble:
		if len(r.content) > 4 {
			return nil, nil, errBroken
		}
		return float64(int32(number(r.content))) / 1000, b, nil //nolint:gosec // fixed point, three decimals
	case typeStr:
		if len(r.content) == 0 || r.content[len(r.content)-1] != 0 {
			return nil, nil, errBroken
		}
		return string(r.content[:len(r.content)-1]), b, nil
	case typeBytes:
		return string(r.content), b, nil
	case typeStruct, typeArray:
		if r.end || len(r.content) != 0 || depth >= maxDepth {
			return nil, nil, errBroken
		}
		var list []any
		var members Struct
		for {
			item, rest, err := next(b)
			if err != nil {
				return nil, nil, err
			}
			b = rest
			if item.end && item.kind == r.kind {
				break
			}
			if r.kind == typeArray {
				v, rest, err := value(item, b, depth+1)
				if err != nil {
					return nil, nil, err
				}
				list, b = append(list, v), rest
				continue
			}
			// Kamailio puts the items of an array that is inside a struct, structs and plain values alike, into the struct itself, with no name
			if item.kind != typeName {
				v, rest, err := value(item, b, depth+1)
				if err != nil {
					return nil, nil, err
				}
				members, b = append(members, Member{"", v}), rest
				continue
			}
			if len(item.content) == 0 {
				return nil, nil, errBroken
			}
			name := string(item.content[:len(item.content)-1])
			first, rest, err := next(b)
			if err != nil {
				return nil, nil, err
			}
			v, rest, err := value(first, rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			members, b = append(members, Member{name, v}), rest
		}
		if r.kind == typeArray {
			return list, b, nil
		}
		return members, b, nil
	}
	return nil, nil, errBroken
}

func decode(b []byte) ([]any, error) {
	var out []any
	for len(b) > 0 {
		r, rest, err := next(b)
		if err != nil {
			return nil, err
		}
		v, rest, err := value(r, rest, 0)
		if err != nil {
			return nil, err
		}
		out, b = append(out, v), rest
	}
	return out, nil
}
