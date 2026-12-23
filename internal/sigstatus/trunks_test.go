// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

func TestTheAddressesOfTheTrunksAreRead(t *testing.T) {
	const second = "\t\tSET: {\n\t\t\tID: 2\n\t\t\tTARGETS: {\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.1:5060;transport=udp\n\t\t\t\t\tFLAGS: IP\n\t\t\t\t}\n\t\t\t}\n\t\t}\n"
	const listing = "{\n\tNRSETS: 1\n\tRECORDS: {\n\t\tSET: {\n\t\t\tID: 1\n\t\t\tTARGETS: {\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.1:5060;transport=udp\n\t\t\t\t\tFLAGS: AP\n\t\t\t\t\tPRIORITY: 100\n\t\t\t\t}\n" +
		"\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.2:5060;transport=udp\n\t\t\t\t\tFLAGS: IP\n\t\t\t\t}\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.3:5061;transport=tls\n\t\t\t\t\tFLAGS: DX\n\t\t\t\t}\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.4:5060;transport=udp\n\t\t\t\t\tFLAGS: TP\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n"
	want := map[string]bool{"1 sip:192.0.2.1:5060;transport=udp": true, "1 sip:192.0.2.2:5060;transport=udp": false, "1 sip:192.0.2.3:5061;transport=tls": false, "1 sip:192.0.2.4:5060;transport=udp": true}
	if got := ParseDispatcher([]byte(listing)); !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
	// two trunks with the same address are two: a check of the one says nothing of the other (one may be TLS, or have another account)
	want[AddressKey(2, "sip:192.0.2.1:5060;transport=udp")] = false
	if got := ParseDispatcher([]byte(strings.Replace(listing, "\t}\n}\n", second+"\t}\n}\n", 1))); !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
	for _, bad := range []string{"", "ID: x\nURI: a\nFLAGS: AP\n", "ID: 1\nURI: a\nFLAGS: ?\n", "ID: 1\nFLAGS: AP\n", "ID: 1\nURI: a b\nFLAGS: AP\n", "error: 500 - command dispatcher.list not found\n", "URI: a\nFLAGS: ?\n", "FLAGS: AP\n", "URI: a b\nFLAGS: AP\n"} {
		if got := ParseDispatcher([]byte(bad)); got != nil {
			t.Errorf("%q: %v", bad, got)
		}
	}
}

func TestTheCallsOfTheCappedTrunksAreCounted(t *testing.T) {
	sizes := map[string]any{"cap_1": int64(3), "cap_2": int64(0)}
	rpc := func(_ string, args ...any) ([]any, error) {
		if v, ok := sizes[args[0].(string)]; ok { //nolint:forcetypeassert // the test's own
			return []any{v}, nil
		}
		return nil, errors.New("404 Profile not found")
	}
	if got := cappedCalls(rpc, time.Minute); !slices.Equal(got, []int{3, 0}) {
		t.Errorf("%v", got)
	}
	sizes["cap_1"] = "many"
	if got := cappedCalls(rpc, time.Minute); got != nil {
		t.Errorf("%v", got)
	}
	sizes["cap_1"] = int64(3)
	if got := cappedCalls(rpc, 0); got != nil { // too slow: some of the counts would be taken for all
		t.Errorf("%v", got)
	}
}

const askStart = "systemctl show kamailio --timestamp=unix -p ActiveEnterTimestamp"

// What only the SNMPv3 agent shows is asked for only for it, and the calls of the trunks with a limit at every second look.
func TestTheTrunksAreAskedForAtASlowPace(t *testing.T) {
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cmds := map[string]string{askStart: "ActiveEnterTimestamp=@1798000000\n", "kamcmd -s unix:/run/kamailio/kamailio_ctl dispatcher.list": "ID: 1\nURI: sip:a\nFLAGS: AP\n"}
	asked := 0
	rpc := func(_ string, args ...any) ([]any, error) {
		if args[0] == "cap_1" {
			asked++
			return []any{int64(asked)}, nil
		}
		return nil, errors.New("404 Profile not found")
	}
	look := func(prev Status, after time.Duration) Status {
		t.Helper()
		st := Status{Time: at.Add(after), Kamailio: Service{Present: true, Active: true}}
		CollectTrunks(fakeRun(cmds, nil), rpc, &st, prev)
		if !st.Addresses["1 sip:a"] {
			t.Errorf("%v", st.Addresses)
		}
		return st
	}
	a := look(Status{}, 0)
	if !a.KamailioSince.Equal(time.Unix(1798000000, 0)) || !slices.Equal(a.CappedCalls, []int{1}) || !a.CappedTime.Equal(at) {
		t.Fatalf("%+v", a)
	}
	b := look(a, 30*time.Second)
	if !slices.Equal(b.CappedCalls, []int{1}) || !b.CappedTime.Equal(at) {
		t.Errorf("%+v", b)
	}
	c := look(b, 60*time.Second)
	if !slices.Equal(c.CappedCalls, []int{2}) || !c.CappedTime.Equal(at.Add(time.Minute)) {
		t.Errorf("%+v", c)
	}
	cmds[askStart] = "ActiveEnterTimestamp=@1798000090\n" // started again: another configuration, whose trunks can be others
	if d := look(c, 90*time.Second); !slices.Equal(d.CappedCalls, []int{3}) {
		t.Errorf("%+v", d)
	}
	for _, bad := range []string{"ActiveEnterTimestamp=\n", "ActiveEnterTimestamp=@0\n", "ActiveEnterTimestamp=Wed 2026-12-23 12:00:00 UTC\n", "", "ActiveEnterTimestamp=@99999999999999\n"} {
		cmds[askStart] = bad
		if e := look(c, 90*time.Second); !e.KamailioSince.IsZero() || !slices.Equal(e.CappedCalls, []int{asked}) {
			t.Errorf("%q: %+v", bad, e)
		}
	}
	// a start that is not known twice says nothing of the trunks being the same
	cmds[askStart] = ""
	unknown := look(c, 120*time.Second)
	if e := look(unknown, 130*time.Second); !slices.Equal(e.CappedCalls, []int{asked}) || slices.Equal(e.CappedCalls, unknown.CappedCalls) {
		t.Errorf("%+v after %+v", e, unknown)
	}
	before := asked
	st := Status{Time: at}
	if CollectTrunks(fakeRun(nil, nil), rpc, &st, a); asked != before || st.CappedCalls != nil {
		t.Error("a service that does not run is asked")
	}
}

// BenchmarkTheCallsOf1000Trunks asks a control socket that answers at once, which is the cost without that of the counting.
func BenchmarkTheCallsOf1000Trunks(b *testing.B) {
	b.Chdir(b.TempDir()) // the path of a socket is short
	l, err := (&net.ListenConfig{}).Listen(b.Context(), "unix", "s")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 512)
			if n, err := c.Read(buf); err == nil && n > 10 {
				_, _ = c.Write(append(append([]byte{0xa1, 0x1f, 0, 0, 0, 2}, buf[6:10]...), 0x10, 5)) // the number 5 with the cookie of the request
			}
			_ = c.Close()
		}
	}()
	rpc := binrpc.Socket("s", time.Second)
	for b.Loop() {
		if n := len(cappedCalls(rpc, time.Minute)); n != 1000 {
			b.Fatal(n)
		}
	}
}
