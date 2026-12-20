// SPDX-License-Identifier: AGPL-3.0-only

package ocsp

import (
	"context"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	xocsp "golang.org/x/crypto/ocsp"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

func pemOf(b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
}

// responder answers every request with the given answer (or a failure when it is nil).
func responder(t *testing.T, answer func() []byte) string {
	return serve(t, func(w http.ResponseWriter, r *http.Request) {
		a := answer()
		if a == nil {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(a)
	})
}

func srcFor(p pki, url string) Source {
	return Source{Context: "carrier", URL: url, CAs: pemOf(p.ca.Raw), Certs: []Cert{{Name: "pbx-peer.pem", PEM: pemOf(p.leaf.Raw)}}}
}

func TestRefreshStagesAnAnswerForEachPinnedCertificate(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	u := responder(t, func() []byte {
		return p.respond(t, xocsp.Good, now.Add(-time.Minute), now.Add(6*time.Hour), p.ca, p.caKey)
	})
	got := Refresh(context.Background(), []Source{srcFor(p, u)}, nil, now)
	e := got["carrier"].Entries
	if len(e) != 1 || len(e[0].Response) == 0 || e[0].Error != "" || !e[0].LastOK.Equal(now) || e[0].Name != "pbx-peer.pem" {
		t.Fatalf("got %+v", got)
	}
}

func TestRefreshKeepsTheOldAnswerWhenTheResponderFails(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	good := p.respond(t, xocsp.Good, now.Add(-time.Minute), now.Add(6*time.Hour), p.ca, p.caKey)
	up := true
	u := responder(t, func() []byte {
		if up {
			return good
		}
		return nil
	})
	first := Refresh(context.Background(), []Source{srcFor(p, u)}, nil, now)
	up = false
	later := now.Add(RefreshEvery + time.Minute)
	second := Refresh(context.Background(), []Source{srcFor(p, u)}, first, later)
	e := second["carrier"].Entries[0]
	if e.Error == "" || len(e.Response) == 0 || !e.LastOK.Equal(now) || !e.LastTry.Equal(later) {
		t.Fatalf("got %+v", e)
	}
}

func TestRefreshAsksAgainOnlyWhenTheAnswerIsOldEnoughOrFailed(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	asked := 0
	good := p.respond(t, xocsp.Good, now.Add(-time.Minute), now.Add(12*time.Hour), p.ca, p.caKey)
	u := responder(t, func() []byte { asked++; return good })
	first := Refresh(context.Background(), []Source{srcFor(p, u)}, nil, now)
	Refresh(context.Background(), []Source{srcFor(p, u)}, first, now.Add(time.Hour))
	if asked != 1 {
		t.Fatalf("asked %d times within the hour", asked)
	}
	Refresh(context.Background(), []Source{srcFor(p, u)}, first, now.Add(RefreshEvery+time.Second))
	if asked != 2 {
		t.Fatalf("asked %d times after six hours", asked)
	}
}

func TestRefreshRefusesAnAnswerSignedByAStranger(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	forged, err := xocsp.CreateResponse(p.other, p.other, xocsp.Response{Status: xocsp.Good, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, p.otherK)
	if err != nil {
		t.Fatal(err)
	}
	u := responder(t, func() []byte { return forged })
	e := Refresh(context.Background(), []Source{srcFor(p, u)}, nil, now)["carrier"].Entries[0]
	if e.Error == "" || len(e.Response) != 0 {
		t.Fatalf("a forged answer was kept: %+v", e)
	}
}

func TestRefreshSaysWhyACertificateCannotBeAsked(t *testing.T) {
	p := newPKI(t)
	s := srcFor(p, "http://127.0.0.1:1/")
	s.CAs = pemOf(p.other.Raw) // the pinned certificate is not signed by it
	e := Refresh(context.Background(), []Source{s}, nil, time.Now())["carrier"].Entries[0]
	if e.Error == "" {
		t.Fatal("no reason was given")
	}
}

func staged(p pki, resp []byte, lastOK time.Time) map[string]Staged {
	return map[string]Staged{"carrier": {Context: "carrier", Entries: []StagedEntry{{Name: "pbx-peer.pem", Response: resp, LastOK: lastOK}}}}
}

func TestPlanTheStateOfEachCertificate(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	src := []Source{srcFor(p, "http://x/")}
	key := "carrier|" + p.leaf.SerialNumber.String()
	for name, c := range map[string]struct {
		resp   []byte
		state  State
		refuse string
	}{
		"good":              {p.respond(t, xocsp.Good, now.Add(-time.Hour), now.Add(7*time.Hour), p.ca, p.caKey), Valid, ""},
		"stale":             {p.respond(t, xocsp.Good, now.Add(-7*time.Hour), now.Add(time.Hour), p.ca, p.caKey), Stale, ""},
		"revoked":           {p.respond(t, xocsp.Revoked, now.Add(-time.Hour), now.Add(7*time.Hour), p.ca, p.caKey), Valid, "revoked"},
		"ended":             {p.respond(t, xocsp.Good, now.Add(-8*time.Hour), now.Add(-time.Minute), p.ca, p.caKey), Expired, "expired"},
		"ended and revoked": {p.respond(t, xocsp.Revoked, now.Add(-8*time.Hour), now.Add(-time.Minute), p.ca, p.caKey), Valid, "revoked"},
		"none":              {nil, Missing, ""},
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := Plan(src, staged(p, c.resp, now), nil, now)
			if len(d.Certs) != 1 || d.Certs[0].State != c.state {
				t.Fatalf("got %+v", d.Certs)
			}
			if got := d.Refuse[key]; got != c.refuse {
				t.Fatalf("refuse %q, want %q", got, c.refuse)
			}
		})
	}
}

func TestPlanIgnoresAStagedAnswerThatDoesNotVerify(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	forged, err := xocsp.CreateResponse(p.other, p.other, xocsp.Response{Status: xocsp.Revoked, RevokedAt: now, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, p.otherK)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := Plan([]Source{srcFor(p, "http://x/")}, staged(p, forged, now), nil, now)
	if len(d.Refuse) != 0 || d.Certs[0].State != Missing {
		t.Fatalf("a forged staged answer was believed: %+v", d)
	}
}

type fakeTable struct {
	rows  map[string]string
	calls []string
}

func (f *fakeTable) dump() []any {
	var rows []any
	for k, v := range f.rows {
		rows = append(rows, binrpc.Struct{{Name: "name", Value: k}, {Name: "value", Value: v}})
	}
	return []any{binrpc.Struct{{Name: "slot", Value: rows}}}
}

func (f *fakeTable) rpc(method string, args ...any) ([]any, error) {
	switch method {
	case "htable.dump":
		return f.dump(), nil
	case "htable.sets":
		f.calls = append(f.calls, "set "+args[1].(string))
		f.rows[args[1].(string)] = args[2].(string)
	case "htable.delete":
		f.calls = append(f.calls, "del "+args[1].(string))
		delete(f.rows, args[1].(string))
	}
	return nil, nil
}

func TestReconcileSetsWhatIsMissingBeforeDeletingWhatIsNotWanted(t *testing.T) {
	f := &fakeTable{rows: map[string]string{"carrier|aa": "revoked", "carrier|bb": "expired"}}
	if err := Reconcile(f.rpc, map[string]string{"carrier|aa": "revoked", "carrier|cc": "revoked"}); err != nil {
		t.Fatal(err)
	}
	if len(f.rows) != 2 || f.rows["carrier|cc"] != "revoked" || f.rows["carrier|aa"] != "revoked" {
		t.Fatalf("table %v", f.rows)
	}
	if len(f.calls) != 2 || f.calls[0] != "set carrier|cc" || f.calls[1] != "del carrier|bb" {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestReconcileChangesAValueThatDiffers(t *testing.T) {
	f := &fakeTable{rows: map[string]string{"carrier|aa": "expired"}}
	if err := Reconcile(f.rpc, map[string]string{"carrier|aa": "revoked"}); err != nil || f.rows["carrier|aa"] != "revoked" {
		t.Fatalf("%v %v", err, f.rows)
	}
}

func TestReconcileDoesNothingWhenTheTableIsRight(t *testing.T) {
	f := &fakeTable{rows: map[string]string{"carrier|aa": "revoked"}}
	if err := Reconcile(f.rpc, map[string]string{"carrier|aa": "revoked"}); err != nil || len(f.calls) != 0 {
		t.Fatalf("%v %v", err, f.calls)
	}
}

func TestSourcesAndStagedFilesAreReadStrictly(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	src := srcFor(p, "http://ocsp.example.net/")
	if err := WriteSources(dir, []Source{src}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSources(dir + "/" + SourcesFile)
	if err != nil || len(got) != 1 || got[0].Context != "carrier" {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := ReadSources(dir + "/absent.json"); err != nil || got != nil {
		t.Fatalf("an absent file: %v %v", got, err)
	}
	bad := src
	bad.URL = "ftp://x/"
	if err := WriteSources(dir, []Source{bad}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSources(dir + "/" + SourcesFile); err == nil {
		t.Fatal("a source with an address that is not http was read")
	}
	st := map[string]Staged{"carrier": {Context: "carrier", Entries: []StagedEntry{{Name: "a.pem", Response: []byte("x")}}}}
	if err := WriteStaged(dir, st); err != nil {
		t.Fatal(err)
	}
	if r := ReadStaged(dir, []string{"carrier", "../x"}); len(r["carrier"].Entries) != 1 || len(r) != 1 {
		t.Fatalf("%v", r)
	}
	if err := WriteStaged(dir, map[string]Staged{"../evil": {}}); err == nil {
		t.Fatal("a context name that is a path was written")
	}
}

// The signalling service reads a serial as a decimal number (BN_bn2dec): that is the key, whatever the number of digits in hex.
func TestTheKeyOfACertificateIsItsSerialInDecimal(t *testing.T) {
	odd := newPKIWithSerial(t, 0xABC)
	now := time.Now()
	resp := odd.respond(t, xocsp.Revoked, now.Add(-time.Hour), now.Add(7*time.Hour), odd.ca, odd.caKey)
	d, _ := Plan([]Source{srcFor(odd, "http://x/")}, staged(odd, resp, now), nil, now)
	if len(d.Refuse) != 1 || d.Refuse["carrier|2748"] != "revoked" {
		t.Fatalf("got %v", d.Refuse)
	}
}

// What the installer has seen is kept by root, where the fetcher cannot reach it: an older answer put back, an answer taken away and a revoked answer replaced by
// a good one cannot make a certificate acceptable again.
func TestAnOlderAnswerPutBackIsIgnoredAndARevokedCertificateStaysRefused(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	src := []Source{srcFor(p, "http://x/")}
	oldGood := p.respond(t, xocsp.Good, now.Add(-30*time.Hour), now.Add(100*time.Hour), p.ca, p.caKey)
	revoked := p.respond(t, xocsp.Revoked, now.Add(-time.Hour), now.Add(7*time.Hour), p.ca, p.caKey)
	key := "carrier|" + p.leaf.SerialNumber.String()
	d, mem := Plan(src, staged(p, revoked, now), nil, now)
	if d.Refuse[key] != "revoked" {
		t.Fatalf("%v", d.Refuse)
	}
	// the fetcher's file is replaced by an older good answer
	d, mem = Plan(src, staged(p, oldGood, now), mem, now.Add(time.Minute))
	if d.Refuse[key] != "revoked" {
		t.Fatalf("an older good answer was taken: %v", d.Refuse)
	}
	// ... or by nothing at all
	d, _ = Plan(src, staged(p, nil, now), mem, now.Add(2*time.Minute))
	if d.Refuse[key] != "revoked" {
		t.Fatalf("an answer taken away was taken as good: %v", d.Refuse)
	}
}

func TestAGoodAnswerThatComesAfterARevokedOneDoesNotLiftIt(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	src := []Source{srcFor(p, "http://x/")}
	key := "carrier|" + p.leaf.SerialNumber.String()
	_, mem := Plan(src, staged(p, p.respond(t, xocsp.Revoked, now.Add(-time.Hour), now.Add(7*time.Hour), p.ca, p.caKey), now), nil, now)
	newer := p.respond(t, xocsp.Good, now, now.Add(7*time.Hour), p.ca, p.caKey)
	if d, _ := Plan(src, staged(p, newer, now), mem, now.Add(time.Minute)); d.Refuse[key] != "revoked" {
		t.Fatalf("%v", d.Refuse)
	}
}

func TestAnAnswerThatWasSeenAndIsGoneRefusesThePeerAsAnEndedOneDoes(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	src := []Source{srcFor(p, "http://x/")}
	key := "carrier|" + p.leaf.SerialNumber.String()
	good := p.respond(t, xocsp.Good, now.Add(-time.Hour), now.Add(7*time.Hour), p.ca, p.caKey)
	d, mem := Plan(src, staged(p, good, now), nil, now)
	if len(d.Refuse) != 0 {
		t.Fatalf("%v", d.Refuse)
	}
	d, _ = Plan(src, staged(p, nil, now), mem, now.Add(time.Minute))
	if d.Refuse[key] != "expired" || d.Certs[0].State != Expired {
		t.Fatalf("%v %+v", d.Refuse, d.Certs)
	}
}

func TestACertificateThatIsReplacedStartsAgainAndNeverSeenMeansFailOpen(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	src := []Source{srcFor(p, "http://x/")}
	_, mem := Plan(src, staged(p, p.respond(t, xocsp.Revoked, now.Add(-time.Hour), now.Add(7*time.Hour), p.ca, p.caKey), now), nil, now)
	// the file now holds another certificate: what was seen of the old one does not carry over
	q := newPKIWithSerial(t, 99)
	src2 := []Source{srcFor(q, "http://x/")}
	if d, _ := Plan(src2, staged(q, nil, now), mem, now); len(d.Refuse) != 0 || d.Certs[0].State != Missing {
		t.Fatalf("%+v", d)
	}
}

func TestTheMemoryIsKeptInAFileOfRoot(t *testing.T) {
	dir := t.TempDir()
	m := Memory{"carrier|pbx.pem": {Fingerprint: "ab", Seen: true, MaxThis: time.Now().UTC(), Revoked: true}}
	if err := WriteMemory(dir, m); err != nil {
		t.Fatal(err)
	}
	got := ReadMemory(dir)
	if got["carrier|pbx.pem"].Fingerprint != "ab" || !got["carrier|pbx.pem"].Revoked {
		t.Fatalf("%v", got)
	}
	if got := ReadMemory(t.TempDir()); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

// One responder that never answers must not use the time of the others: each context has a share of its own.
func TestAResponderThatNeverAnswersDoesNotStarveTheNextContext(t *testing.T) {
	old := perSource
	perSource = 150 * time.Millisecond
	t.Cleanup(func() { perSource = old })
	p := newPKI(t)
	now := time.Now()
	hang := make(chan struct{})
	slow := serve(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	})
	t.Cleanup(func() { close(hang) }) // after the server's own cleanup was registered: it runs before it, and lets the handler go
	good := p.respond(t, xocsp.Good, now.Add(-time.Minute), now.Add(6*time.Hour), p.ca, p.caKey)
	fast := responder(t, func() []byte { return good })
	a, b := srcFor(p, slow), srcFor(p, fast)
	a.Context, b.Context = "aaa", "bbb"
	got := Refresh(context.Background(), []Source{a, b}, nil, now)
	if got["aaa"].Entries[0].Error == "" || len(got["bbb"].Entries[0].Response) == 0 {
		t.Fatalf("%+v", got)
	}
	// the one that waited longest goes first the next time
	prev := map[string]Staged{"aaa": {Context: "aaa", Entries: []StagedEntry{{Name: "pbx-peer.pem", LastTry: now}}}, "bbb": {Context: "bbb", Entries: []StagedEntry{{Name: "pbx-peer.pem", LastTry: now.Add(-time.Hour)}}}}
	if order := sourceOrder([]Source{a, b}, prev); order[0].Context != "bbb" {
		t.Fatalf("%v", order)
	}
}
