// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type exchanges struct {
	mu sync.Mutex
	e  []Exchange
}

func (x *exchanges) add(e Exchange) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.e = append(x.e, e)
}

func (x *exchanges) all() []Exchange {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]Exchange(nil), x.e...)
}

// Every query put to a server is reported with whose call it is, what was sent, what came back and from where: the record of the call (i3 logging).
func TestEveryQueryIsReportedWithItsAnswer(t *testing.T) {
	f := newFake(t, true)
	var seen exchanges
	c := testConfig(f)
	c.Observe = seen.add
	r := newRouter(t, c)
	q := query("1")
	q.SIPCallID = "abc@192.0.2.1"
	want(t, r.Route(context.Background(), q), "psap-a", ReasonRouted, SourceServer)
	// answered from the cache: nothing was asked
	want(t, r.Route(context.Background(), q), "psap-a", ReasonRouted, SourceCache)
	got := seen.all()
	if len(got) != 1 {
		t.Fatalf("%d exchanges", len(got))
	}
	e := got[0]
	if e.CallID != q.CallID || e.IncidentTrackingID != q.IncidentTrackingID || e.SIPCallID != q.SIPCallID {
		t.Errorf("whose: %q %q %q", e.CallID, e.IncidentTrackingID, e.SIPCallID)
	}
	if !strings.Contains(string(e.Request), "<findService") || !strings.Contains(string(e.Response), "<findServiceResponse") || e.Failure != ReasonRouted {
		t.Errorf("what: request %d bytes, response %d bytes, failure %v", len(e.Request), len(e.Response), e.Failure)
	}
	if !strings.HasPrefix(e.Server, "127.0.0.1:") || e.Sent.IsZero() || e.Received.Before(e.Sent) {
		t.Errorf("where and when: %q %v %v", e.Server, e.Sent, e.Received)
	}
}

// A server that gives no answer is in the record too, with why, and so is the one asked after it.
func TestAQueryWithoutAnAnswerIsReportedWithWhy(t *testing.T) {
	bad, good := newFake(t, true), newFake(t, true)
	bad.mode.Store("down")
	var seen exchanges
	c := testConfig(bad, good)
	c.Observe = seen.add
	want(t, route(newRouter(t, c), "1"), "psap-a", ReasonRouted, SourceServer)
	got := seen.all()
	if len(got) != 2 {
		t.Fatalf("%d exchanges", len(got))
	}
	if got[0].Failure == ReasonRouted || got[1].Failure != ReasonRouted || got[0].Server == got[1].Server {
		t.Errorf("%v from %q, then %v from %q", got[0].Failure, got[0].Server, got[1].Failure, got[1].Server)
	}
}

// What is reported holds the caller's location: it must not reach a log by being printed.
func TestAnExchangeIsNotPrinted(t *testing.T) {
	s := fmt.Sprintf("%v %+v %s", Exchange{Request: []byte("<gml:pos>10 1</gml:pos>")}, Exchange{Response: []byte("secret")}, Exchange{CallID: "x"})
	if strings.Contains(s, "gml") || strings.Contains(s, "secret") {
		t.Error(s)
	}
}
