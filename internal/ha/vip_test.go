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

type fakeNet struct {
	have      map[string]bool
	calls     []string
	failAdd   string // an address whose add fails
	failDel   string
	failAnn   string
	failQuery bool
}

func key2(ifn string, p netip.Prefix) string { return ifn + " " + p.String() }

func (f *fakeNet) Has(_ context.Context, ifn string, p netip.Prefix) (bool, error) {
	if f.failQuery {
		return false, errors.New("query failed")
	}
	return f.have[key2(ifn, p)], nil
}
func (f *fakeNet) Add(ctx context.Context, ifn string, p netip.Prefix) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.calls = append(f.calls, "add "+key2(ifn, p))
	if p.Addr().String() == f.failAdd {
		return errors.New("add failed")
	}
	f.have[key2(ifn, p)] = true
	return nil
}
func (f *fakeNet) Remove(ctx context.Context, ifn string, p netip.Prefix) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.calls = append(f.calls, "del "+key2(ifn, p))
	if p.Addr().String() == f.failDel {
		return errors.New("del failed")
	}
	delete(f.have, key2(ifn, p))
	return nil
}
func (f *fakeNet) Announce(_ context.Context, ifn string, a netip.Addr) error {
	f.calls = append(f.calls, "announce "+ifn+" "+a.String())
	if a.String() == f.failAnn {
		return errors.New("announce failed")
	}
	return nil
}

func vips() []VIP {
	return []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.20/24")}, {Iface: "eth1", Prefix: netip.MustParsePrefix("2001:db8::20/64")}}
}

func TestTakeAddsEveryAddressAndAnnouncesIt(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}}
	h := &Holder{VIPs: vips(), Net: f}
	if err := h.Take(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"add eth1 192.0.2.20/24", "add eth1 2001:db8::20/64", "announce eth1 192.0.2.20", "announce eth1 2001:db8::20"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("%v", f.calls)
	}
	if held, err := h.Held(context.Background()); err != nil || !held {
		t.Errorf("held %v %v", held, err)
	}
}

func TestTakeIsIdempotentAndAnnouncesAgain(t *testing.T) {
	f := &fakeNet{have: map[string]bool{"eth1 192.0.2.20/24": true}}
	h := &Holder{VIPs: vips(), Net: f}
	if err := h.Take(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if c == "add eth1 192.0.2.20/24" {
			t.Error("an address that was there was added again")
		}
	}
	if !contains(f.calls, "announce eth1 192.0.2.20") {
		t.Error("a held address was not announced again (a switch may have forgotten it)")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestAFailedAddRollsBackWhatThisCallAdded(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}, failAdd: "2001:db8::20"}
	h := &Holder{VIPs: vips(), Net: f}
	if err := h.Take(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if len(f.have) != 0 {
		t.Errorf("a half-held pair of addresses was left: %v", f.have)
	}
}

func TestARollbackLeavesWhatWasHeldBefore(t *testing.T) {
	f := &fakeNet{have: map[string]bool{"eth1 192.0.2.20/24": true}, failAdd: "2001:db8::20"}
	h := &Holder{VIPs: vips(), Net: f}
	_ = h.Take(context.Background())
	if !f.have["eth1 192.0.2.20/24"] {
		t.Error("an address held before the call was removed by the rollback")
	}
}

func TestAFailedAnnounceIsReportedButTheAddressStaysHeld(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}, failAnn: "192.0.2.20"}
	h := &Holder{VIPs: vips(), Net: f}
	err := h.Take(context.Background())
	if err == nil || !strings.Contains(err.Error(), "announce") {
		t.Fatalf("%v", err)
	}
	if held, _ := h.Held(context.Background()); !held {
		t.Error("the addresses were given up because an announcement failed: the node is active and must hold them")
	}
}

func TestReleaseRemovesEveryAddressAndKeepsGoingOnAnError(t *testing.T) {
	f := &fakeNet{have: map[string]bool{"eth1 192.0.2.20/24": true, "eth1 2001:db8::20/64": true}, failDel: "192.0.2.20"}
	h := &Holder{VIPs: vips(), Net: f}
	if err := h.Release(context.Background()); err == nil {
		t.Error("a failure was hidden")
	}
	if f.have["eth1 2001:db8::20/64"] {
		t.Error("the second address was not removed after the first failed")
	}
	f2 := &fakeNet{have: map[string]bool{}}
	if err := (&Holder{VIPs: vips(), Net: f2}).Release(context.Background()); err != nil || len(f2.calls) != 0 {
		t.Errorf("nothing held: %v %v", err, f2.calls)
	}
}

func TestHeldIsFalseWhenOneIsMissingAndAnErrorWhenTheQueryFails(t *testing.T) {
	f := &fakeNet{have: map[string]bool{"eth1 192.0.2.20/24": true}}
	h := &Holder{VIPs: vips(), Net: f}
	if held, err := h.Held(context.Background()); held || err != nil {
		t.Errorf("%v %v", held, err)
	}
	f.failQuery = true
	if _, err := h.Held(context.Background()); err == nil {
		t.Error("a failed query was taken for a no")
	}
}

func TestAHolderNeedsAddressesAValidInterfaceAndANet(t *testing.T) {
	for name, h := range map[string]*Holder{
		"no net":            {VIPs: vips()},
		"no vips":           {Net: &fakeNet{}},
		"bad interface":     {VIPs: []VIP{{Iface: "eth1; rm", Prefix: netip.MustParsePrefix("192.0.2.20/24")}}, Net: &fakeNet{}},
		"empty iface":       {VIPs: []VIP{{Prefix: netip.MustParsePrefix("192.0.2.20/24")}}, Net: &fakeNet{}},
		"no prefix":         {VIPs: []VIP{{Iface: "eth1"}}, Net: &fakeNet{}},
		"a network address": {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.0/24")}}, Net: &fakeNet{}},
		"unspecified":       {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("0.0.0.0/0")}}, Net: &fakeNet{}},
		"loopback":          {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("127.0.0.1/8")}}, Net: &fakeNet{}},
		"unspecified host":  {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("0.0.0.0/32")}}, Net: &fakeNet{}},
		"link local":        {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("fe80::1/64")}}, Net: &fakeNet{}},
		"v4 in v6":          {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("::ffff:192.0.2.20/128")}}, Net: &fakeNet{}},
		"multicast":         {VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix("224.0.0.5/24")}}, Net: &fakeNet{}},
	} {
		if err := h.Take(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The rollback must not run on the context that may have caused the failure.
func TestTheRollbackRunsEvenWhenTheContextIsDone(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}}
	ctx, cancel := context.WithCancel(context.Background())
	h := &Holder{VIPs: vips(), Net: &cancelAfterFirstAdd{fakeNet: f, cancel: cancel}}
	if err := h.Take(ctx); err == nil {
		t.Fatal("no error")
	}
	if len(f.have) != 0 {
		t.Errorf("the first address stayed held after the context ended: %v", f.have)
	}
}

type cancelAfterFirstAdd struct {
	*fakeNet
	cancel context.CancelFunc
}

func (c *cancelAfterFirstAdd) Add(ctx context.Context, ifn string, p netip.Prefix) error {
	err := c.fakeNet.Add(ctx, ifn, p)
	c.cancel() // the deadline passes after the first address is on
	return err
}

// Every address is added before any is announced, and a failed add announces nothing (a switch must not learn an address that is then taken away).
func TestNothingIsAnnouncedUntilEveryAddressIsOn(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}, failAdd: "2001:db8::20"}
	_ = (&Holder{VIPs: vips(), Net: f}).Take(context.Background())
	for _, c := range f.calls {
		if strings.HasPrefix(c, "announce") {
			t.Errorf("announced before the pair was held: %v", f.calls)
		}
	}
	g := &fakeNet{have: map[string]bool{}}
	_ = (&Holder{VIPs: vips(), Net: g}).Take(context.Background())
	want := []string{"add eth1 192.0.2.20/24", "add eth1 2001:db8::20/64", "announce eth1 192.0.2.20", "announce eth1 2001:db8::20"}
	if !reflect.DeepEqual(g.calls, want) {
		t.Errorf("%v", g.calls)
	}
}

func TestAFailedAnnouncementIsATypedErrorSoItIsNotTakenForAFailedTake(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}, failAnn: "192.0.2.20"}
	err := (&Holder{VIPs: vips(), Net: f}).Take(context.Background())
	if !errors.Is(err, ErrAnnounce) {
		t.Errorf("%v", err)
	}
	g := &fakeNet{have: map[string]bool{}, failAdd: "192.0.2.20"}
	if err := (&Holder{VIPs: vips(), Net: g}).Take(context.Background()); errors.Is(err, ErrAnnounce) || err == nil {
		t.Errorf("a failed add was taken for an announcement: %v", err)
	}
}

func TestMoreAddressesAreRefused(t *testing.T) {
	for name, v := range map[string][]VIP{
		"broadcast":   {{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.255/24")}},
		"a /0":        {{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.20/0")}},
		"a short v4":  {{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.20/7")}},
		"a short v6":  {{Iface: "eth1", Prefix: netip.MustParsePrefix("2001:db8::20/47")}},
		"v4-compat":   {{Iface: "eth1", Prefix: netip.MustParsePrefix("::102:304/96")}},
		"duplicate":   {{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.20/24")}, {Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.20/24")}},
		"on two nics": {{Iface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.20/24")}, {Iface: "eth2", Prefix: netip.MustParsePrefix("192.0.2.20/24")}},
	} {
		if err := (&Holder{VIPs: v, Net: &fakeNet{have: map[string]bool{}}}).Take(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, ok := range []string{"192.0.2.20/31", "192.0.2.20/32", "2001:db8::20/127", "2001:db8::20/128", "10.0.0.5/8"} {
		if err := (&Holder{VIPs: []VIP{{Iface: "eth1", Prefix: netip.MustParsePrefix(ok)}}, Net: &fakeNet{have: map[string]bool{}}}).Take(context.Background()); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

// A Release that comes while a Take is going stops it and the two never interleave.
func TestTakeAndReleaseDoNotInterleave(t *testing.T) {
	f := &slowNet{fakeNet: &fakeNet{have: map[string]bool{}}, gate: make(chan struct{}), entered: make(chan struct{}, 1)}
	h := &Holder{VIPs: vips(), Net: f}
	done := make(chan error, 1)
	go func() { done <- h.Take(context.Background()) }()
	<-f.entered
	rel := make(chan error, 1)
	go func() { rel <- h.Release(context.Background()) }()
	select {
	case err := <-rel:
		t.Fatalf("%v: Release ran while Take was in the middle", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(f.gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-rel; err != nil {
		t.Fatal(err)
	}
	if len(f.have) != 0 {
		t.Errorf("held after the release: %v", f.have)
	}
}

type slowNet struct {
	*fakeNet
	gate    chan struct{}
	entered chan struct{}
}

func (s *slowNet) Add(ctx context.Context, ifn string, p netip.Prefix) error {
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	<-s.gate
	return s.fakeNet.Add(ctx, ifn, p)
}

func TestPresentCountsTheAddressesThatAreOnTheInterface(t *testing.T) {
	f := &fakeNet{have: map[string]bool{}}
	h := &Holder{VIPs: vips(), Net: f}
	if have, total, err := h.Present(context.Background()); err != nil || have != 0 || total != len(vips()) {
		t.Errorf("%d %d %v", have, total, err)
	}
	f.have["eth1 192.0.2.20/24"] = true
	if have, total, err := h.Present(context.Background()); err != nil || have != 1 || total != len(vips()) {
		t.Errorf("%d %d %v", have, total, err)
	}
	for _, v := range vips() {
		f.have[key2(v.Iface, v.Prefix)] = true
	}
	if have, total, _ := h.Present(context.Background()); have != total {
		t.Errorf("%d %d", have, total)
	}
	f.failQuery = true
	if _, _, err := h.Present(context.Background()); err == nil {
		t.Error("a failed query was taken for a count")
	}
	bad := &Holder{Net: f}
	if _, _, err := bad.Present(context.Background()); err == nil {
		t.Error("a holder that is not set up answered")
	}
}
