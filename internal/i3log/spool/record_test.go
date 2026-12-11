// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

func TestRecordRoundTrip(t *testing.T) {
	in := Record{Type: i3log.Route, Enqueued: time.UnixMilli(1765360000123), Payload: []byte(`{"a":1}`)}
	b, err := EncodeRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	out, n, err := DecodeRecord(append(b, 0xff, 0xee))
	if err != nil || n != len(b) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if out.Type != in.Type || !out.Enqueued.Equal(in.Enqueued) || !bytes.Equal(out.Payload, in.Payload) {
		t.Fatalf("round trip: %+v", out)
	}
}

func TestRecordEveryTruncationIsTorn(t *testing.T) {
	b, _ := EncodeRecord(Record{Type: i3log.CallStart, Enqueued: time.UnixMilli(5), Payload: []byte("{}")})
	for i := 0; i < len(b); i++ {
		if _, _, err := DecodeRecord(b[:i]); !errors.Is(err, ErrTorn) {
			t.Fatalf("cut at %d: %v", i, err)
		}
	}
}

func TestRecordBitFlipIsCorrupt(t *testing.T) {
	b, _ := EncodeRecord(Record{Type: i3log.CallStart, Enqueued: time.UnixMilli(5), Payload: []byte(`{"x":"y"}`)})
	for i := 4; i < len(b); i++ { // the length (first four bytes) may make it torn instead
		c := bytes.Clone(b)
		c[i] ^= 0x01
		if _, _, err := DecodeRecord(c); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("flip at %d: %v", i, err)
		}
	}
}

func TestRecordRefusesUnknownTypeAndHugePayload(t *testing.T) {
	if _, err := EncodeRecord(Record{Type: "Nope", Payload: []byte("{}")}); err == nil {
		t.Error("unknown type encoded")
	}
	if _, err := EncodeRecord(Record{Type: i3log.Route, Payload: make([]byte, i3log.MaxEventBytes+1)}); err == nil {
		t.Error("huge payload encoded")
	}
	huge := []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1}
	if _, _, err := DecodeRecord(huge); !errors.Is(err, ErrCorrupt) {
		t.Errorf("huge length: %v", err)
	}
}

func FuzzDecodeRecord(f *testing.F) {
	good, _ := EncodeRecord(Record{Type: i3log.MediaEnd, Enqueued: time.UnixMilli(9), Payload: []byte(`{"k":"v"}`)})
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xff}, 40))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, n, err := DecodeRecord(b)
		if err != nil {
			if !errors.Is(err, ErrTorn) && !errors.Is(err, ErrCorrupt) {
				t.Fatalf("unclassified error %v", err)
			}
			return
		}
		if n <= 0 || n > len(b) || len(r.Payload) > i3log.MaxEventBytes {
			t.Fatalf("n=%d of %d", n, len(b))
		}
		again, err := EncodeRecord(r) // what decodes must encode back to the same bytes
		if err != nil || !bytes.Equal(again, b[:n]) {
			t.Fatalf("re-encode differs: %v", err)
		}
	})
}
