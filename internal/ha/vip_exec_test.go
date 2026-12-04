// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type recRun struct {
	argv [][]string
	out  string
	err  error
}

func (r *recRun) run(_ context.Context, argv []string) (string, error) {
	r.argv = append(r.argv, argv)
	return r.out, r.err
}

func TestTheCommandsThatHoldAnAddress(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("192.0.2.20/24"), netip.MustParsePrefix("2001:db8::20/64")
	r := &recRun{}
	n := &IPNet{Run: r.run}
	ctx := context.Background()
	_ = n.Add(ctx, "eth1", v4)
	_ = n.Add(ctx, "eth1", v6)
	_ = n.Remove(ctx, "eth1", v4)
	want := [][]string{
		{"ip", "addr", "add", "192.0.2.20/24", "dev", "eth1"},
		{"ip", "-6", "addr", "add", "2001:db8::20/64", "dev", "eth1", "nodad"},
		{"ip", "addr", "del", "192.0.2.20/24", "dev", "eth1"},
	}
	if !reflect.DeepEqual(r.argv, want) {
		t.Errorf("%q", r.argv)
	}
}

// Only an address that is on the interface is announced.
func TestOnlyAnAddressThatIsOnTheInterfaceIsAnnounced(t *testing.T) {
	r := &recRun{out: "2: eth1    inet 192.0.2.20/24 brd 192.0.2.255 scope global eth1\\       valid_lft forever\n2: eth1    inet6 2001:db8::20/64 scope global \\       valid_lft forever\n"}
	var sent []string
	n := &IPNet{Run: r.run, Send: func(_ context.Context, ifn string, a netip.Addr) error {
		sent = append(sent, ifn+" "+a.String())
		return nil
	}}
	ctx := context.Background()
	for _, a := range []string{"192.0.2.20", "2001:db8::20", "192.0.2.1", "10.0.0.1"} {
		_ = n.Announce(ctx, "eth1", netip.MustParseAddr(a))
	}
	if !reflect.DeepEqual(sent, []string{"eth1 192.0.2.20", "eth1 2001:db8::20"}) {
		t.Errorf("%q", sent)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := n.Announce(cctx, "eth1", netip.MustParseAddr("192.0.2.20")); err == nil {
		t.Error("announced on a context that was done")
	}
}

func TestHasReadsTheAddressesOfTheInterface(t *testing.T) {
	out := "2: eth1    inet 192.0.2.20/24 brd 192.0.2.255 scope global eth1\\       valid_lft forever\n" +
		"2: eth1    inet6 2001:db8::20/64 scope global \\       valid_lft forever\n" +
		"2: eth1    inet 192.0.2.200/24 brd 192.0.2.255 scope global secondary eth1\\       valid_lft forever\n"
	r := &recRun{out: out}
	n := &IPNet{Run: r.run}
	ctx := context.Background()
	out += "3: eth1    inet6 ::1.2.3.4/96 scope global\\ valid_lft forever\n3: eth1    inet6 2001:db8::30/64 scope global tentative dadfailed\\ valid_lft forever\n3: eth1    inet 198.51.100.7/32 scope global eth1\\ valid_lft forever\n"
	r.out = out
	for p, want := range map[string]bool{"::102:304/96": true, "198.51.100.7/32": true, "192.0.2.20/24": true, "2001:db8::20/64": true, "192.0.2.2/24": false, "192.0.2.21/24": false} {
		got, err := n.Has(ctx, "eth1", netip.MustParsePrefix(p))
		if err != nil || got != want {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
	if !reflect.DeepEqual(r.argv[0], []string{"ip", "-o", "addr", "show", "dev", "eth1"}) {
		t.Errorf("%q", r.argv[0])
	}
	r.err = errors.New("no such device")
	if _, err := n.Has(ctx, "eth1", netip.MustParsePrefix("192.0.2.20/24")); err == nil {
		t.Error("a failed command was taken for a no")
	}
}

func TestAnAddressOrAnInterfaceThatCouldBeAnOptionIsNeverPassedOn(t *testing.T) {
	r := &recRun{}
	n := &IPNet{Run: r.run}
	ctx := context.Background()
	p := netip.MustParsePrefix("192.0.2.20/24")
	for _, ifn := range []string{"-x", "eth1 up", "", "a/b", "eth1\n"} {
		if err := n.Add(ctx, ifn, p); err == nil {
			t.Errorf("%q accepted", ifn)
		}
		if _, err := n.Has(ctx, ifn, p); err == nil {
			t.Errorf("%q accepted by Has", ifn)
		}
	}
	if len(r.argv) != 0 {
		t.Errorf("commands ran: %q", r.argv)
	}
}

func TestADadFailedAddressIsNotHeldAndAnotherPrefixIsAnError(t *testing.T) {
	r := &recRun{out: "3: eth1    inet6 2001:db8::30/64 scope global tentative dadfailed\\ valid_lft forever\n2: eth1    inet 198.51.100.7/32 scope global eth1\\ valid_lft forever\n"}
	n := &IPNet{Run: r.run}
	if has, err := n.Has(context.Background(), "eth1", netip.MustParsePrefix("2001:db8::30/64")); has || err == nil {
		t.Errorf("a failed address counted as held: %v %v", has, err)
	}
	if has, err := n.Has(context.Background(), "eth1", netip.MustParsePrefix("198.51.100.7/24")); has || err == nil {
		t.Errorf("the same address with another prefix was not flagged: %v %v", has, err)
	}
}

func TestTheProgramsAreFoundInFixedDirectoriesAndRunWithAMinimalEnvironment(t *testing.T) {
	env := childEnv()
	if len(env) != 2 || env[0] != "PATH="+fixedPath || env[1] != "LC_ALL=C" {
		t.Errorf("%q", env)
	}
	if _, err := lookTool("definitely-not-a-tool"); err == nil {
		t.Error("a missing tool was found")
	}
}

func TestAChildGetsOnlyTheFixedEnvironment(t *testing.T) {
	t.Setenv("OSBC_SECRET_FOR_TEST", "leak")
	out, err := runProcess(context.Background(), []string{"/bin/sh", "-c", "echo \"$PATH|$LC_ALL|$OSBC_SECRET_FOR_TEST\""})
	if err != nil || strings.TrimSpace(out) != fixedPath+"|C|" {
		t.Errorf("%q %v", out, err)
	}
}

// A grandchild that keeps the output open does not hold the wait after the context ends.
func TestAStuckCommandIsStoppedAtTheDeadlineEvenWithAGrandchild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runProcess(ctx, []string{"/bin/sh", "-c", "sleep 30 & sleep 30"})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

func TestAToolThatOthersCanWriteIsNotUsed(t *testing.T) {
	if _, err := lookTool("sh"); err != nil {
		t.Skip("no sh in the fixed directories on this machine")
	}
	if got, err := lookTool("sh"); err != nil || !strings.HasPrefix(got, "/") {
		t.Errorf("%q %v", got, err)
	}
}
