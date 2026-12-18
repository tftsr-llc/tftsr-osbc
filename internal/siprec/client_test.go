// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func clientFor(t *testing.T, f *fake) (*ControlClient, *Control) {
	t.Helper()
	c, _ := controlFor(f)
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	return &ControlClient{Base: srv.URL}, c
}

func TestTheClientStartsListsAndStops(t *testing.T) {
	cl, _ := clientFor(t, &fake{})
	st, err := cl.Start(context.Background(), "call-1")
	if err != nil || !st.Recording || st.CallID != "call-1" {
		t.Fatalf("%+v %v", st, err)
	}
	list, err := cl.List(context.Background())
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	if err := cl.Stop(context.Background(), "call-1"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Stop(context.Background(), "call-1"); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("stopping twice: %v", err)
	}
}

func TestTheClientTellsTheKindsOfFailureApart(t *testing.T) {
	cl, _ := clientFor(t, &fake{})
	if _, err := cl.Start(context.Background(), "nope"); !errors.Is(err, ErrNoCall) {
		t.Errorf("no such call: %v", err)
	}
	cl2, _ := clientFor(t, &fake{failed: map[string]bool{"a": true, "b": true}})
	if _, err := cl2.Start(context.Background(), "call-1"); !errors.Is(err, ErrNoServer) {
		t.Errorf("no server answered: %v", err)
	}
	if _, err := (&ControlClient{Base: "http://127.0.0.1:1"}).Start(context.Background(), "call-1"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("the service is not there: %v", err)
	}
	if _, err := cl.Start(context.Background(), "a\r\nb"); err == nil {
		t.Error("an unsafe Call-ID was sent")
	}
}

func TestTheClientRefusesAnAnswerThatIsTooLargeOrNotJSON(t *testing.T) {
	big := httptest.NewServer(nil)
	big.Close()
	for name, body := range map[string]string{"html": "<html>", "big": `[` + strings.Repeat(`{"call_id":"x"},`, 100000) + `{}]`} {
		srv := httptest.NewServer(handlerOf(body))
		cl := &ControlClient{Base: srv.URL}
		if _, err := cl.List(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
}

func handlerOf(body string) *staticHandler { return &staticHandler{body: body} }

type staticHandler struct{ body string }

func (h *staticHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(h.body))
}
