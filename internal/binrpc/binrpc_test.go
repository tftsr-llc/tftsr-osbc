// SPDX-License-Identifier: AGPL-3.0-only

package binrpc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The byte examples are those of Kamailio's src/modules/ctl/binrpc.h.

// serve answers one request with a body, and gives back the request it read.
func serve(t *testing.T, kind byte, body []byte, cookieOff uint32) (net.Conn, <-chan []byte) {
	t.Helper()
	client, server := net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		defer func() { _ = server.Close() }()
		head := make([]byte, 2)
		if _, err := io.ReadFull(server, head); err != nil {
			return
		}
		lenLen, cookieLen := int(head[1]>>2&3)+1, int(head[1]&3)+1
		rest := make([]byte, lenLen+cookieLen)
		_, _ = io.ReadFull(server, rest)
		n := 0
		for _, b := range rest[:lenLen] {
			n = n<<8 | int(b)
		}
		cookie := uint32(0)
		for _, b := range rest[lenLen:] {
			cookie = cookie<<8 | uint32(b)
		}
		req := make([]byte, n)
		_, _ = io.ReadFull(server, req)
		got <- req
		c := cookie + cookieOff
		//nolint:gosec // the bytes of two numbers, one at a time
		out := []byte{0xA1, kind<<4 | 3<<2 | 3, byte(len(body) >> 24), byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)), byte(c >> 24), byte(c >> 16), byte(c >> 8), byte(c)}
		_, _ = server.Write(append(out, body...))
	}()
	return client, got
}

func call(t *testing.T, kind byte, body []byte, method string, args ...any) ([]any, []byte, error) {
	t.Helper()
	conn, got := serve(t, kind, body, 0)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	v, err := roundTrip(conn, 1<<20, method, args...)
	var req []byte
	select {
	case req = <-got:
	default:
	}
	return v, req, err
}

func TestARequestCarriesTheMethodAndItsArguments(t *testing.T) {
	_, req, err := call(t, 1, nil, "x.y", "abc", 7, 0, -1, strings.Repeat("a", 300))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x41, 'x', '.', 'y', 0, 0x41, 'a', 'b', 'c', 0, 0x10, 7, 0x00, 0x40, 0xff, 0xff, 0xff, 0xff}
	want = append(want, 0xA1, 0x01, 0x2d) // 301 bytes, with the 0
	want = append(append(want, strings.Repeat("a", 300)...), 0)
	if !bytes.Equal(req, want) {
		t.Errorf("% x", req)
	}
}

func TestAReplyOfStructsAndArraysIsRead(t *testing.T) {
	body := []byte{
		0x03, // struct
		0x75, 'i', 'n', 't', 'v', 'a', 'l', 0, 0x10, 0x03,
		0x25, 's', 0, 0x41, 'a', 'b', 'c', 0,
		0x25, 'c', 0, 0x03, 0x25, 'n', 0, 0x20, 0x01, 0x00, 0x83, // a struct inside
		0x83,
		0x04, 0x10, 0x07, 0x41, 'a', 'b', 'c', 0, 0x84, // [7 "abc"]
		0x66, 'a', 'b', 'c', 'd', 'e', 'f', // bytes
	}
	got, _, err := call(t, 1, body, "x")
	if err != nil {
		t.Fatal(err)
	}
	want := []any{
		Struct{{"intval", int64(3)}, {"s", "abc"}, {"c", Struct{{"n", int64(256)}}}},
		[]any{int64(7), "abc"},
		"abcdef",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%#v", got)
	}
	s := got[0].(Struct)
	if s.Int("intval") != 3 || s.String("s") != "abc" || s.Struct("c").Int("n") != 256 || s.String("none") != "" {
		t.Errorf("%#v", s)
	}
}

func TestAFaultIsAnErrorWithItsCode(t *testing.T) {
	_, _, err := call(t, 3, []byte{0x20, 0x01, 0x94, 0x91, 10, 'N', 'o', 't', ' ', 'f', 'o', 'u', 'n', 'd', 0}, "x")
	var f *Fault
	if !errors.As(err, &f) || f.Code != 404 || f.Reason != "Not found" {
		t.Errorf("%v", err)
	}
}

// A reply that is cut, too large, nested without end or not ours is an error and no result: a listing that is half read is not a listing.
func TestABrokenReplyIsRefused(t *testing.T) {
	for name, body := range map[string][]byte{
		"a string longer than the reply": {0x91, 0xff, 'a'},
		"a struct without an end":        {0x03, 0x25, 's', 0, 0x10, 1},
		"an end without a struct":        {0x83},
		"an unknown type in a struct":    {0x03, 0x0f, 0x83},
		"nesting without end":            bytes.Repeat([]byte{0x04}, 10000),
		"a length of lengths too long":   {0xf1, 1, 1, 1, 1, 1, 1, 1},
		"an unknown type":                {0x0f},
	} {
		if v, _, err := call(t, 1, body, "x"); err == nil {
			t.Errorf("%s: %#v", name, v)
		}
	}
	conn, _ := serve(t, 1, nil, 1)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := roundTrip(conn, 1<<20, "x"); err == nil {
		t.Error("the answer to another request")
	}
	conn, _ = serve(t, 1, make([]byte, 2000), 0)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := roundTrip(conn, 1000, "x"); err == nil {
		t.Error("a reply above the limit")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte{0x03, 0x25, 's', 0, 0x41, 'a', 'b', 'c', 0, 0x83})
	f.Add([]byte{0x04, 0x10, 0x07, 0x84})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = decode(b) })
}

// What Kamailio 6.1.5 really sends for the variables of a dialog: an array inside a struct comes as a struct that holds structs with
// no name (the header file says a struct cannot hold an array).
func TestAnArrayInsideAStructAsKamailioSendsIt(t *testing.T) {
	body := []byte("\x03Uh_id\x00 \x19|\x95\nvariables\x00\x03\x03emedia\x00!1\x00\x83\x03\x95\ninit_cseq\x00!7\x00\x83\x83\x95\tprofiles\x00\x03\x83eflags\x00\x00\x83")
	got, _, err := call(t, 1, body, "x")
	if err != nil {
		t.Fatal(err)
	}
	want := []any{Struct{{"h_id", int64(6524)}, {"variables", Struct{{"", Struct{{"media", "1"}}}, {"", Struct{{"init_cseq", "7"}}}}}, {"profiles", Struct(nil)}, {"flags", int64(0)}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%#v", got)
	}
}

// The plain values of an array inside a struct are put in the struct with no name too: a dialog in a profile says so this way. Without this a
// call to a trunk with a cap could not be read, and a force ended none.
func TestPlainValuesOfAnArrayInsideAStruct(t *testing.T) {
	body := []byte("\x03\x95\tprofiles\x00\x03\x91\x09licensed\x00\x61cap_1\x00\x10\x07\x83eflags\x00\x00\x83")
	got, _, err := call(t, 1, body, "x")
	if err != nil {
		t.Fatal(err)
	}
	want := []any{Struct{{"profiles", Struct{{"", "licensed"}, {"", "cap_1"}, {"", int64(7)}}}, {"flags", int64(0)}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%#v", got)
	}
}

// The control socket is named the way kamcmd takes it ("unix:/run/kamailio/kamailio_ctl", the address the other programs of the SBC keep): a dial of that
// text as a file name found no file, and the recording lookup could not list a call on a real host.
func TestAControlSocketNamedWithTheUnixPrefixIsReached(t *testing.T) {
	dir, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "ctl")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	reached := make(chan bool, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			reached <- true
			_ = c.Close()
		}
	}()
	for _, name := range []string{path, "unix:" + path} {
		_, _ = Call(name, time.Second, "dlg.dlg_list")
		select {
		case <-reached:
		case <-time.After(2 * time.Second):
			t.Errorf("%q was not reached", name)
		}
	}
}
