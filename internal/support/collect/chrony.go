// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"time"
)

// The state of the time service, asked from chronyd itself with the monitoring commands of its protocol (candm.h, version 6: they change nothing). chronyc is not run:
// SELinux gives it a domain of its own, which the system refuses to a service that cannot gain privileges.

const (
	chronyVersion  = 6
	chronySources  = 14
	chronySource   = 15
	chronyTracking = 33
	chronyHead     = 28 // of an answer

	chronyIsCount, chronyIsSource, chronyIsTracking = 2, 3, 5 // the kinds of the answers
	maxTimeSources                                  = 64
)

type timeState struct {
	Tracking timeTracking `json:"tracking"`
	Sources  []timeSource `json:"sources"`
}

// timeTracking is what "chronyc tracking" shows; the numbers are seconds and parts per million.
type timeTracking struct {
	ReferenceID    string    `json:"reference_id"`
	Source         string    `json:"source,omitempty"`
	Stratum        int       `json:"stratum"`
	Leap           string    `json:"leap"`
	ReferenceTime  time.Time `json:"reference_time,omitzero"`
	Correction     float64   `json:"correction"`
	LastOffset     float64   `json:"last_offset"`
	RMSOffset      float64   `json:"rms_offset"`
	FrequencyPPM   float64   `json:"frequency_ppm"`
	ResidualPPM    float64   `json:"residual_frequency_ppm"`
	SkewPPM        float64   `json:"skew_ppm"`
	RootDelay      float64   `json:"root_delay"`
	RootDispersion float64   `json:"root_dispersion"`
	UpdateInterval float64   `json:"update_interval"`
}

type timeSource struct {
	Address      string  `json:"address"`
	Mode         string  `json:"mode"`
	State        string  `json:"state"`
	Stratum      int     `json:"stratum"`
	PollLog2     int     `json:"poll_log2"`
	Reachability string  `json:"reachability"` // octal: the last 8 answers
	LastSample   uint32  `json:"last_sample_seconds"`
	Measured     float64 `json:"measured_offset"`
	Offset       float64 `json:"offset"` // the same, with what the clock was corrected by since
	Error        float64 `json:"error"`
}

func chronyState(ctx context.Context, addr string) (timeState, error) {
	var st timeState
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return st, err
	}
	defer func() { _ = c.Close() }()
	b, err := chronyAsk(ctx, c, chronyTracking, 0, chronyIsTracking, 76)
	if err != nil {
		return st, err
	}
	u16, u32 := binary.BigEndian.Uint16, binary.BigEndian.Uint32
	high := int64(u32(b[28:]))
	if high == math.MaxInt32 { // a system without it
		high = 0
	}
	at := time.Unix(high<<32|int64(u32(b[32:])), int64(u32(b[36:]))).UTC()
	if at.Year() < 1 || at.Year() > 9999 { // no time that can be written
		at = time.Time{}
	}
	f := func(i int) float64 { return chronyFloat(u32(b[40+4*i:])) }
	st.Tracking = timeTracking{ReferenceID: fmt.Sprintf("%08X", u32(b)), Source: chronyAddress(b[4:]), Stratum: int(u16(b[24:])), Leap: named(int(u16(b[26:])), "normal", "insert a second", "delete a second", "not synchronised"),
		ReferenceTime: at, Correction: f(0), LastOffset: f(1), RMSOffset: f(2), FrequencyPPM: f(3), ResidualPPM: f(4), SkewPPM: f(5), RootDelay: f(6), RootDispersion: f(7), UpdateInterval: f(8)}
	if b, err = chronyAsk(ctx, c, chronySources, 0, chronyIsCount, 4); err != nil {
		return st, err
	}
	for i := range min(u32(b), maxTimeSources) {
		if b, err = chronyAsk(ctx, c, chronySource, i, chronyIsSource, 48); err != nil {
			return st, err
		}
		st.Sources = append(st.Sources, timeSource{Address: chronyAddress(b), PollLog2: int(int16(u16(b[20:]))), Stratum: int(u16(b[22:])), //nolint:gosec // a signed number
			State: named(int(u16(b[24:])), "selected", "not selectable", "a falseticker", "jittery", "unselected", "selectable"), Mode: named(int(u16(b[26:])), "server", "peer", "reference clock"),
			Reachability: fmt.Sprintf("%o", u16(b[30:])), LastSample: u32(b[32:]), Measured: chronyFloat(u32(b[36:])), Offset: chronyFloat(u32(b[40:])), Error: chronyFloat(u32(b[44:]))})
	}
	return st, nil
}

func named(i int, names ...string) string {
	if i < len(names) {
		return names[i]
	}
	return fmt.Sprintf("%d", i)
}

// chronyAsk sends a command and gives the content of its answer, at least want bytes. A datagram can be lost, also here: it is sent three times.
func chronyAsk(ctx context.Context, c net.Conn, command uint16, index uint32, kind uint16, want int) ([]byte, error) {
	q := make([]byte, max(20+4+4, chronyHead+want)+64) // (a request is at least as long as its answer, or it is not answered)
	q[0], q[1] = chronyVersion, 1
	binary.BigEndian.PutUint16(q[4:], command)
	if _, err := rand.Read(q[8:12]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(q[20:], index)
	var last error
	for try := range uint16(3) {
		binary.BigEndian.PutUint16(q[6:], try)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := c.Write(q); err != nil {
			last = err
			continue
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		for {
			a := make([]byte, 1024)
			n, err := c.Read(a)
			if err != nil {
				last = err
				break
			}
			if n < chronyHead || a[0] != chronyVersion || a[1] != 2 || binary.BigEndian.Uint16(a[4:]) != command || string(a[16:20]) != string(q[8:12]) {
				continue // of another question
			}
			if s := binary.BigEndian.Uint16(a[8:]); s != 0 {
				return nil, fmt.Errorf("it refused the question (%d)", s)
			}
			if k := binary.BigEndian.Uint16(a[6:]); k != kind {
				return nil, fmt.Errorf("it gave another answer (%d)", k)
			}
			if n < chronyHead+want {
				return nil, errors.New("its answer is too short")
			}
			return a[chronyHead:n], nil
		}
	}
	return nil, last
}

// chronyFloat reads a number of the protocol: 7 bits of an exponent and 25 of a coefficient, both signed.
func chronyFloat(x uint32) float64 {
	exp, coef := int32(x)>>25, int32(x<<7)>>7 //nolint:gosec // signed numbers in the bits of one word
	return math.Ldexp(float64(coef), int(exp)-25)
}

// chronyAddress reads an address: 16 bytes, and which of them count.
func chronyAddress(b []byte) string {
	switch binary.BigEndian.Uint16(b[16:]) {
	case 1:
		return netip.AddrFrom4([4]byte(b[:4])).String()
	case 2:
		return netip.AddrFrom16([16]byte(b[:16])).String()
	default:
		return ""
	}
}
