// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// A record is: length (4 bytes, big endian, of what follows the CRC), CRC-32C of the rest (4 bytes), type code (1), enqueue time (8, Unix
// milliseconds), the payload (the event's JSON).
const (
	recPrefix    = 8
	recFixed     = 9
	maxRecord    = recPrefix + recFixed + i3log.MaxEventBytes
	typeUnknown  = i3log.Type("unknown")
	classSIP     = 0 // CallSignalingMessage: shed first
	classMedia   = 1
	classOther   = 2 // call, LoST, location and route events: kept
	classesCount = 3
)

// ErrTorn: the bytes end inside a record (a crash while writing). ErrCorrupt: a record that is complete but is not one.
var (
	ErrTorn    = errors.New("i3 spool: record is incomplete")
	ErrCorrupt = errors.New("i3 spool: record is damaged")
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// The codes are written to disk: add at the end, never reorder.
var typeCodes = []i3log.Type{
	i3log.CallStart, i3log.CallEnd, i3log.CallSignalingMessage, i3log.LostQuery, i3log.LostResponse, i3log.LocationQuery, i3log.LocationResponse,
	i3log.Route, i3log.MediaStart, i3log.MediaEnd,
}

func codeOf(t i3log.Type) (byte, bool) {
	for i, c := range typeCodes {
		if c == t {
			return byte(i + 1), true //nolint:gosec // ten types
		}
	}
	return 0, false
}

func typeOf(code byte) (i3log.Type, bool) {
	if code == 0 || int(code) > len(typeCodes) {
		return "", false
	}
	return typeCodes[code-1], true
}

// classOf is the priority when the spool overflows: the lower is shed first.
func classOf(t i3log.Type) int {
	switch t {
	case i3log.CallSignalingMessage:
		return classSIP
	case i3log.MediaStart, i3log.MediaEnd:
		return classMedia
	}
	return classOther
}

// Record is one spooled event.
type Record struct {
	Type     i3log.Type
	Enqueued time.Time
	Payload  []byte
}

// EncodeRecord writes the on-disk form of r.
func EncodeRecord(r Record) ([]byte, error) {
	code, ok := codeOf(r.Type)
	if !ok {
		return nil, errors.New("i3 spool: unknown event type")
	}
	if len(r.Payload) > i3log.MaxEventBytes {
		return nil, i3log.ErrTooLarge
	}
	b := make([]byte, recPrefix+recFixed+len(r.Payload))
	binary.BigEndian.PutUint32(b[0:], uint32(recFixed+len(r.Payload))) //nolint:gosec // bounded above
	b[recPrefix] = code
	binary.BigEndian.PutUint64(b[recPrefix+1:], uint64(r.Enqueued.UnixMilli())) //nolint:gosec // a time
	copy(b[recPrefix+recFixed:], r.Payload)
	binary.BigEndian.PutUint32(b[4:], crc32.Checksum(b[recPrefix:], crcTable))
	return b, nil
}

// DecodeRecord reads the record at the start of b and returns it with the number of bytes it took. ErrTorn when b ends inside it, ErrCorrupt when
// it is complete and wrong. The payload is a copy.
func DecodeRecord(b []byte) (Record, int, error) {
	if len(b) < recPrefix {
		return Record{}, 0, ErrTorn
	}
	n := binary.BigEndian.Uint32(b)
	if n < recFixed || n > recFixed+i3log.MaxEventBytes {
		return Record{}, 0, ErrCorrupt
	}
	total := recPrefix + int(n)
	if len(b) < total {
		return Record{}, 0, ErrTorn
	}
	if crc32.Checksum(b[recPrefix:total], crcTable) != binary.BigEndian.Uint32(b[4:]) {
		return Record{}, 0, ErrCorrupt
	}
	typ, ok := typeOf(b[recPrefix])
	if !ok {
		return Record{}, 0, ErrCorrupt
	}
	ms := int64(binary.BigEndian.Uint64(b[recPrefix+1:])) //nolint:gosec // a time
	return Record{Type: typ, Enqueued: time.UnixMilli(ms), Payload: append([]byte(nil), b[recPrefix+recFixed:total]...)}, total, nil
}
