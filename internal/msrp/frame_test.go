// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func read(t *testing.T, in string, lim Limits) (*Frame, error) {
	t.Helper()
	return ReadFrame(bufio.NewReader(strings.NewReader(in)), lim)
}

const send = "MSRP a1b2 SEND\r\n" +
	"To-Path: msrp://sbc.example:2855/s1;tcp\r\n" +
	"From-Path: msrp://caller.example:7777/c1;tcp\r\n" +
	"Message-ID: 87652\r\n" +
	"Byte-Range: 1-5/5\r\n" +
	"Content-Type: text/plain\r\n" +
	"\r\n" +
	"hello\r\n" +
	"-------a1b2$\r\n"

func TestARequestWithABodyIsRead(t *testing.T) {
	f, err := read(t, send, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if f.TID != "a1b2" || f.Method != "SEND" || f.Status != 0 {
		t.Fatalf("start line: %+v", f)
	}
	if string(f.Body) != "hello" || f.Flag != '$' {
		t.Fatalf("body %q flag %q", f.Body, f.Flag)
	}
	if got := f.Get("message-id"); got != "87652" {
		t.Fatalf("header names are case-insensitive: %q", got)
	}
	if got := f.Get("Content-Type"); got != "text/plain" {
		t.Fatalf("content type %q", got)
	}
}

func TestAnEmptySendHasNoBlankLine(t *testing.T) {
	in := "MSRP t9 SEND\r\nTo-Path: msrp://a:1/x;tcp\r\nFrom-Path: msrp://b:2/y;tcp\r\nMessage-ID: m\r\n-------t9$\r\n"
	f, err := read(t, in, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Body) != 0 || f.Flag != '$' {
		t.Fatalf("%+v", f)
	}
}

func TestAResponseIsRead(t *testing.T) {
	in := "MSRP a1b2 200 OK\r\nTo-Path: msrp://b:2/y;tcp\r\nFrom-Path: msrp://a:1/x;tcp\r\n-------a1b2$\r\n"
	f, err := read(t, in, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != 200 || f.Method != "" || f.Comment != "OK" {
		t.Fatalf("%+v", f)
	}
}

func TestAResponseMayHaveNoComment(t *testing.T) {
	f, err := read(t, "MSRP a 413\r\n-------a$\r\n", DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != 413 || f.Comment != "" {
		t.Fatalf("%+v", f)
	}
}

func TestEveryContinuationFlagIsKept(t *testing.T) {
	for _, flag := range []byte{'$', '+', '#'} {
		in := "MSRP a SEND\r\nMessage-ID: m\r\nByte-Range: 1-2/*\r\nContent-Type: text/plain\r\n\r\nhi\r\n-------a" + string(flag) + "\r\n"
		f, err := read(t, in, DefaultLimits)
		if err != nil {
			t.Fatalf("%c: %v", flag, err)
		}
		if f.Flag != flag {
			t.Fatalf("flag %c read as %c", flag, f.Flag)
		}
	}
}

// The body is binary: it may hold CR, LF and even a line that looks like an end line of another transaction.
func TestABodyMayHoldAnythingButItsOwnEndLine(t *testing.T) {
	body := "line1\r\n-------other$\r\n\x00\xff\r\n-------a"
	in := "MSRP a SEND\r\nMessage-ID: m\r\nContent-Type: application/octet-stream\r\n\r\n" + body + "\r\n-------a$\r\n"
	f, err := read(t, in, DefaultLimits)
	if err == nil {
		t.Fatalf("a body holding its own end line must not be read as one frame; got %q", f.Body)
	}
	body = "line1\r\n-------other$\r\n\x00\xff\r\n"
	in = "MSRP a SEND\r\nMessage-ID: m\r\nContent-Type: application/octet-stream\r\n\r\n" + body + "\r\n-------a$\r\n"
	f, err = read(t, in, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Body) != body {
		t.Fatalf("body %q", f.Body)
	}
}

func TestTwoFramesInARowAreReadOneAtATime(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(send + send))
	for i := 0; i < 2; i++ {
		if _, err := ReadFrame(r, DefaultLimits); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
	}
	if _, err := ReadFrame(r, DefaultLimits); !errors.Is(err, io.EOF) {
		t.Fatalf("after the last frame: %v", err)
	}
}

func TestAFrameCutShortIsNotAFrame(t *testing.T) {
	for _, in := range []string{
		send[:10],
		send[:len(send)-4],
		"MSRP a SEND\r\nMessage-ID: m\r\n",
	} {
		if _, err := read(t, in, DefaultLimits); err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("%q: want an error that is not a clean end, got %v", in, err)
		}
	}
}

func TestMalformedFramesAreRefused(t *testing.T) {
	cases := map[string]string{
		"no MSRP":             "HTTP a SEND\r\n-------a$\r\n",
		"no transaction":      "MSRP  SEND\r\n-------a$\r\n",
		"no method":           "MSRP a\r\n-------a$\r\n",
		"bare LF":             "MSRP a SEND\nMessage-ID: m\n-------a$\n",
		"bad flag":            "MSRP a SEND\r\nMessage-ID: m\r\n-------a!\r\n",
		"end line differs":    "MSRP a SEND\r\nMessage-ID: m\r\n-------b$\r\n",
		"header no colon":     "MSRP a SEND\r\nMessage-ID m\r\n-------a$\r\n",
		"empty header name":   "MSRP a SEND\r\n: v\r\n-------a$\r\n",
		"space in name":       "MSRP a SEND\r\nMessage ID: m\r\n-------a$\r\n",
		"lower method":        "MSRP a send\r\nMessage-ID: m\r\n-------a$\r\n",
		"status out of range": "MSRP a 99\r\n-------a$\r\n",
		"status too big":      "MSRP a 1000\r\n-------a$\r\n",
		"short tid":           "MSRP \r\n-------a$\r\n",
		"tid with space":      "MSRP a b SEND\r\n-------a$\r\n",
		"NUL in a header":     "MSRP a SEND\r\nMessage-ID: m\x00\r\n-------a$\r\n",
		"body no type":        "MSRP a SEND\r\nMessage-ID: m\r\n\r\nx\r\n-------a$\r\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if f, err := read(t, in, DefaultLimits); err == nil {
				t.Fatalf("accepted: %+v", f)
			}
		})
	}
}

func TestTheTransactionIdentifierIsBounded(t *testing.T) {
	long := strings.Repeat("a", 33)
	if _, err := read(t, "MSRP "+long+" SEND\r\nMessage-ID: m\r\n-------"+long+"$\r\n", DefaultLimits); err == nil {
		t.Fatal("a transaction id of 33 characters is refused")
	}
	if _, err := read(t, "MSRP a$b SEND\r\nMessage-ID: m\r\n-------a$b$\r\n", DefaultLimits); err == nil {
		t.Fatal("a transaction id holds only letters, digits and a few marks")
	}
}

func TestTheLimitsAreEnforced(t *testing.T) {
	lim := Limits{MaxLine: 64, MaxHeaders: 3, MaxBody: 8}
	long := "MSRP a SEND\r\nMessage-ID: " + strings.Repeat("x", 100) + "\r\n-------a$\r\n"
	if _, err := read(t, long, lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a long line: %v", err)
	}
	many := "MSRP a SEND\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n-------a$\r\n"
	if _, err := read(t, many, lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("too many headers: %v", err)
	}
	big := "MSRP a SEND\r\nMessage-ID: m\r\nContent-Type: text/plain\r\n\r\n123456789\r\n-------a$\r\n"
	if _, err := read(t, big, lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a body over the limit: %v", err)
	}
	ok := "MSRP a SEND\r\nMessage-ID: m\r\nContent-Type: text/plain\r\n\r\n12345678\r\n-------a$\r\n"
	if _, err := read(t, ok, lim); err != nil {
		t.Fatalf("a body at the limit: %v", err)
	}
}

// A body that never ends must not be buffered without bound.
func TestAnEndlessBodyIsStopped(t *testing.T) {
	head := "MSRP a SEND\r\nMessage-ID: m\r\nContent-Type: text/plain\r\n\r\n"
	r := bufio.NewReader(io.MultiReader(strings.NewReader(head), endless{}))
	if _, err := ReadFrame(r, Limits{MaxLine: 1024, MaxHeaders: 16, MaxBody: 4096}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'z'
	}
	return len(p), nil
}

func TestAFrameIsWrittenAsItWasRead(t *testing.T) {
	f, err := read(t, send, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := f.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	if out.String() != send {
		t.Fatalf("written:\n%q\nread:\n%q", out.String(), send)
	}
}

func TestAFrameWithNoBodyIsWrittenWithoutABlankLine(t *testing.T) {
	f := &Frame{TID: "t", Method: "SEND", Flag: '$'}
	f.Set("Message-ID", "m")
	var out bytes.Buffer
	if _, err := f.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	want := "MSRP t SEND\r\nMessage-ID: m\r\n-------t$\r\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
}

func TestAHeaderValueCannotInjectALine(t *testing.T) {
	f := &Frame{TID: "t", Method: "SEND", Flag: '$'}
	f.Set("Message-ID", "m\r\nTo-Path: msrp://evil/x;tcp")
	var out bytes.Buffer
	if _, err := f.WriteTo(&out); err == nil {
		t.Fatalf("written: %q", out.String())
	}
}

func TestABodyHoldingItsOwnEndLineIsNotWritten(t *testing.T) {
	f := &Frame{TID: "t", Method: "SEND", Flag: '$', Body: []byte("a\r\n-------t$\r\nb")}
	f.Set("Content-Type", "text/plain")
	var out bytes.Buffer
	if _, err := f.WriteTo(&out); err == nil {
		t.Fatalf("written: %q", out.String())
	}
}

func TestABodyWithoutAContentTypeIsNotWritten(t *testing.T) {
	f := &Frame{TID: "t", Method: "SEND", Flag: '$', Body: []byte("x")}
	var out bytes.Buffer
	if _, err := f.WriteTo(&out); err == nil {
		t.Fatalf("written: %q", out.String())
	}
}

func TestARepeatedHeaderKeepsItsOrder(t *testing.T) {
	in := "MSRP a SEND\r\nUse-Path: msrp://x:1/a;tcp\r\nUse-Path: msrp://y:1/b;tcp\r\nMessage-ID: m\r\n-------a$\r\n"
	f, err := read(t, in, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Values("use-path"); len(got) != 2 || got[0] != "msrp://x:1/a;tcp" || got[1] != "msrp://y:1/b;tcp" {
		t.Fatalf("%v", got)
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add(send)
	f.Add("MSRP a 200 OK\r\n-------a$\r\n")
	f.Add("MSRP a SEND\r\nMessage-ID: m\r\n-------a+\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		lim := Limits{MaxLine: 512, MaxHeaders: 16, MaxBody: 1024}
		fr, err := ReadFrame(bufio.NewReader(strings.NewReader(in)), lim)
		if err != nil {
			return
		}
		// What is accepted must be written, and read again as the same frame.
		var out bytes.Buffer
		if _, err := fr.WriteTo(&out); err != nil {
			t.Fatalf("an accepted frame is not written: %v (%q)", err, in)
		}
		again, err := ReadFrame(bufio.NewReader(&out), lim)
		if err != nil {
			t.Fatalf("a written frame is not read: %v", err)
		}
		if again.TID != fr.TID || again.Method != fr.Method || again.Status != fr.Status || again.Flag != fr.Flag || !bytes.Equal(again.Body, fr.Body) {
			t.Fatalf("round trip: %+v != %+v", again, fr)
		}
	})
}
