// SPDX-License-Identifier: AGPL-3.0-only

package hostdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// reply is what the test's name server says to a question.
type reply struct {
	rcode, flags byte // flags: 4 in aa, 2 tc (the third byte)
	noRecursion  bool
	answers      []rec
	drop         bool
	other        bool   // first an answer to another question, with an address
	tcp          *reply // over TCP, when it is another
}

type rec struct {
	name string // empty: the question's
	typ  uint16
	data []byte
}

func wire(name string) []byte {
	var b []byte
	for _, l := range strings.Split(name, ".") {
		b = append(append(b, byte(len(l))), l...) //nolint:gosec // a short test answer
	}
	return append(b, 0)
}

func ip4(s string) rec { return rec{typ: typeA, data: netip.MustParseAddr(s).AsSlice()} }

func (r reply) message(q []byte) []byte {
	b := slices.Clone(q)
	b[2] = 0x81 | r.flags
	b[3] = r.rcode | 0x80
	if r.noRecursion {
		b[3] = r.rcode
	}
	b[7] = byte(len(r.answers)) //nolint:gosec // a short test answer
	for _, a := range r.answers {
		if a.name == "" {
			b = append(b, 0xc0, 12)
		} else {
			b = append(b, wire(a.name)...)
		}
		b = binary.BigEndian.AppendUint16(b, a.typ)
		b = append(b, 0, 1, 0, 0, 0, 60)
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(a.data))), a.data...) //nolint:gosec // a short test answer
	}
	return b
}

// server answers by name and type ("carrier.example a", "... aaaa"); what is not listed does not exist.
func server(t *testing.T, zone map[string]reply) (addr string, asked *atomic.Int32) {
	t.Helper()
	asked = &atomic.Int32{}
	var pc net.PacketConn
	var l net.Listener
	for range 20 { // a port that is free for both
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil { //nolint:noctx // a socket of the test
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil { //nolint:noctx // as above
			break
		}
		_ = pc.Close()
	}
	t.Cleanup(func() { _, _ = pc.Close(), l.Close() })
	look := func(q []byte) (reply, []byte) {
		asked.Add(1)
		name, next, _ := readName(q, 12)
		kind := map[uint16]string{typeA: " a", typeAAAA: " aaaa"}[binary.BigEndian.Uint16(q[next:])]
		r, ok := zone[name+kind]
		if !ok {
			r = reply{rcode: 3}
		}
		return r, q
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			r, q := look(slices.Clone(b[:n]))
			if r.drop {
				continue
			}
			if r.other {
				for _, change := range []func([]byte){func(m []byte) { m[0] ^= 1 }, func(m []byte) { m[13] ^= 1 }, func(m []byte) { m[2] = 1 }} {
					m := reply{answers: []rec{ip4("203.0.113.66")}}.message(q)
					change(m)
					_, _ = pc.WriteTo(m, from)
				}
			}
			_, _ = pc.WriteTo(r.message(q), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var n [2]byte
			_, _ = io.ReadFull(c, n[:])
			b := make([]byte, binary.BigEndian.Uint16(n[:]))
			_, _ = io.ReadFull(c, b)
			r, q := look(b)
			if r.tcp != nil {
				r = *r.tcp
			}
			m := r.message(q)
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)) //nolint:gosec // a short test answer
			_ = c.Close()
		}
	}()
	return pc.LocalAddr().String(), asked
}

func resolver(hosts, conf string, t *testing.T, servers ...string) *Resolver {
	t.Helper()
	dir := t.TempDir()
	for n, b := range map[string]string{"hosts": hosts, "resolv.conf": conf} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := NewResolver(filepath.Join(dir, "hosts"), filepath.Join(dir, "resolv.conf"))
	if len(servers) > 0 {
		r.servers = servers
	}
	r.wait = 200 * time.Millisecond
	return r
}

func show(r Result) string {
	s := string(r.Verdict)
	for _, a := range r.Addrs {
		s += " " + a.String()
	}
	return s
}

// getent says the same (exit 2) of a name that does not exist and of a name server that is silent or refuses: here each is told apart.
func TestWhatAnAnswerSays(t *testing.T) {
	many := reply{}
	for i := range 100 {
		many.answers = append(many.answers, rec{typ: typeA, data: []byte{10, 0, 0, byte(i)}})
	}
	addr, _ := server(t, map[string]reply{
		"ok.example a":        {answers: []rec{ip4("198.51.100.7"), ip4("198.51.100.8")}},
		"ok.example aaaa":     {answers: []rec{{typ: typeAAAA, data: netip.MustParseAddr("2001:db8::7").AsSlice()}}},
		"empty.example a":     {},
		"servfail.example a":  {rcode: 2},
		"refused.example a":   {rcode: 5},
		"silent.example a":    {drop: true},
		"referral.example a":  {noRecursion: true},
		"own.example a":       {noRecursion: true, flags: 4},
		"alias.example a":     {answers: []rec{{typ: typeCNAME, data: wire("real.example")}, {name: "real.example", typ: typeA, data: []byte{198, 51, 100, 9}}, {name: "stray.example", typ: typeA, data: []byte{203, 0, 113, 66}}}},
		"loop.example a":      {answers: []rec{{typ: typeCNAME, data: wire("loop.example")}}},
		"forged.example a":    {other: true, answers: []rec{ip4("198.51.100.10")}},
		"big.example a":       {flags: 2, tcp: &many},
		"wrongsize.example a": {answers: []rec{{typ: typeA, data: []byte{1, 2, 3}}}},
	})
	r := resolver("192.0.2.5 Box.example box # x\n2001:db8::5 box.example\n# 192.0.2.6 no.example\n", "", t, addr)
	for _, c := range []struct {
		name   string
		family int
		want   string
	}{
		{"ok.example", 4, "answered 198.51.100.7 198.51.100.8"},
		{"OK.example.", 6, "answered 2001:db8::7"},
		{"nowhere.example", 4, "gone"},
		{"empty.example", 4, "gone"},
		{"own.example", 4, "gone"},
		{"servfail.example", 4, "silent"},
		{"refused.example", 4, "silent"},
		{"silent.example", 4, "silent"},
		{"referral.example", 4, "silent"},
		{"alias.example", 4, "answered 198.51.100.9"},
		{"loop.example", 4, "gone"},
		{"forged.example", 4, "answered 198.51.100.10"},
		{"wrongsize.example", 4, "silent"},
		{"box.example", 4, "answered 192.0.2.5"},
		{"box.example", 6, "answered 2001:db8::5"},
		{"box", 6, "gone"},
		{"a..example", 4, "silent"},
	} {
		if got := show(r.Lookup(context.Background(), c.name, c.family)); got != c.want {
			t.Errorf("%s (%d): %s, want %s", c.name, c.family, got, c.want)
		}
	}
	if got := r.Lookup(context.Background(), "big.example", 4); got.Verdict != Answered || len(got.Addrs) != maxAddrs {
		t.Errorf("an answer cut short is asked for again over TCP: %s", show(got))
	}
}

// The name of a trunk is a full name: the search list is for names without a dot, whatever ndots says.
func TestTheNextServerIsAskedAndTheSearchListIsFollowed(t *testing.T) {
	dead, _ := server(t, map[string]reply{"x.example a": {drop: true}, "y.example a": {rcode: 5}, "pbx.corp.example a": {drop: true}, "dotted.name.corp.example a": {drop: true}})
	alive, _ := server(t, map[string]reply{"x.example a": {answers: []rec{ip4("198.51.100.7")}}, "y.example a": {answers: []rec{ip4("198.51.100.8")}},
		"pbx.corp.example a": {answers: []rec{ip4("198.51.100.9")}}, "dotted.name.corp.example a": {answers: []rec{ip4("198.51.100.10")}}})
	r := resolver("", "search lan corp.example\noptions ndots:3 timeout:1 attempts:9\n", t, dead, alive)
	if r.tries != maxTry {
		t.Errorf("tries %d", r.tries)
	}
	for name, want := range map[string]string{"x.example": "answered 198.51.100.7", "y.example": "answered 198.51.100.8", "pbx": "answered 198.51.100.9", "dotted.name": "gone"} {
		if got := show(r.Lookup(context.Background(), name, 4)); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	// (with ndots, and without)
	r = resolver("", "search corp.example\n", t, alive)
	if got := show(r.Lookup(context.Background(), "dotted.name", 4)); got != "gone" {
		t.Errorf("a full name was looked for in the search list: %s", got)
	}
	// silence about the name itself does not turn into the answer for a longer name of the search list
	quiet, _ := server(t, map[string]reply{"dotted.name a": {drop: true}, "dotted.name.corp.example a": {answers: []rec{ip4("203.0.113.66")}}})
	r = resolver("", "search corp.example\n", t, quiet)
	if got := show(r.Lookup(context.Background(), "dotted.name", 4)); got != "silent" {
		t.Errorf("%s", got)
	}
}

func TestResolvConfIsRead(t *testing.T) {
	r := resolver("", "# x\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\nnameserver 192.0.2.2\nnameserver 192.0.2.3\ndomain a.example\nsearch b.example. c.example\noptions use-vc timeout:30 ndots:3 rotate\n", t)
	if strings.Join(r.servers, " ") != "192.0.2.1:53 [fe80::1%eth0]:53 192.0.2.2:53" || strings.Join(r.search, " ") != "b.example c.example" || !r.tcp {
		t.Errorf("%+v", r)
	}
	if r = resolver("", "", t); strings.Join(r.servers, " ") != "127.0.0.1:53" {
		t.Errorf("%+v", r)
	}
}

func TestALookupEndsInTime(t *testing.T) {
	a, _ := server(t, map[string]reply{"x.example a": {drop: true}})
	r := resolver("", "", t, a, a, a)
	r.wait = 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if got := show(r.Lookup(ctx, "x.example", 4)); got != "silent" || time.Since(start) > 2*time.Second {
		t.Errorf("%s after %v", got, time.Since(start))
	}
}

func FuzzAnswer(f *testing.F) {
	q, err := question(7, "x.example", typeA)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(reply{answers: []rec{ip4("198.51.100.7"), {typ: typeCNAME, data: []byte{0xc0, 12}}}}.message(q))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _, _, _ = answer(b, q, "x.example", typeA) })
}

// Whoever wants to forge an answer without seeing the question has to guess its number.
func TestTheNumberOfAQuestionIsRandom(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	ids := make(chan uint16, 64)
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			ids <- binary.BigEndian.Uint16(b)
			b[2], b[3] = 0x81, 0x83 // no such name
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
	r := resolver("", "", t, pc.LocalAddr().String())
	steps, last := map[uint16]bool{}, uint16(0)
	const asked = 20
	for range asked {
		r.Lookup(context.Background(), "x.example", 4)
		id := <-ids
		steps[id-last], last = true, id
	}
	if len(steps) < asked-3 { // the same step twice is chance; a counter has one step
		t.Errorf("%d different steps between the numbers of %d questions", len(steps), asked)
	}
}

// A name with a dot that relied on the search list has no address any more. The list is asked once more, only to say how the name is written in full.
func TestTheNameInFullIsFoundForTheMessage(t *testing.T) {
	ns, _ := server(t, map[string]reply{"trunk.site.lan a": {rcode: 3}, "trunk.site.corp.example a": {rcode: 0}, "trunk.site.corp.example aaaa": {answers: []rec{{typ: typeAAAA, data: netip.MustParseAddr("2001:db8::9").AsSlice()}}},
		"known.site.lan a": {answers: []rec{ip4("198.51.100.9")}}, "plain.lan a": {answers: []rec{ip4("198.51.100.9")}}})
	r := resolver("198.51.100.1 known.site\n", "search lan corp.example\n", t, ns)
	for name, want := range map[string]string{"trunk.site": "trunk.site.corp.example", "Trunk.Site": "trunk.site.corp.example", "trunk.site.": "", "other.site": "", "known.site": "", "plain": ""} {
		if got := r.InFull(context.Background(), name, []int{4, 6}); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := show(r.Lookup(context.Background(), "trunk.site", 6)); got != "gone" {
		t.Errorf("the search list gave an address: %s", got)
	}
}
