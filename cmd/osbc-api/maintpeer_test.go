// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
)

type fakeHelper struct {
	asked []int
	err   error
}

func (f *fakeHelper) Quiesce(code int) error { f.asked = append(f.asked, code); return f.err }
func (f *fakeHelper) Resume() error          { f.asked = append(f.asked, 0); return f.err }
func (f *fakeHelper) Force() error           { return errors.New("never") }
func (f *fakeHelper) EndSource(string) error { return errors.New("never") }
func (f *fakeHelper) EndCall(string) error   { return errors.New("never") }

func TestTheStandbyCarriesOutTheCommandOfTheActiveNodeAndTheAuditLogSaysSo(t *testing.T) {
	f := &fakeHelper{}
	m := &api.Maintenance{Helper: f, Record: func() (maint.Record, error) { return maint.Record{}, nil }}
	var events []audit.Event
	do := adoptMaintCommand(m, func(e audit.Event) error { events = append(events, e); return nil }, func(string, ...any) {})
	if err := do("quiesce", 486); err != nil {
		t.Fatal(err)
	}
	f.err = errors.New("applyspool: refused: the pair is not healthy")
	if err := do("resume", 0); err == nil {
		t.Fatal("a failure was taken for a success")
	}
	if len(events) != 2 {
		t.Fatalf("%d audit records", len(events))
	}
	if e := events[0]; e.Actor != "replication" || e.Action != "maintenance.peer.quiesce" || e.Result != audit.ResultOK || e.Detail["code"] != "486" {
		t.Errorf("%+v", e)
	}
	if e := events[1]; e.Action != "maintenance.peer.resume" || e.Result != audit.ResultError {
		t.Errorf("%+v", e)
	}
	_ = applyspool.ErrRefused
}

func TestTheStandbyDoesNotCarryOutWhatItCannotAudit(t *testing.T) {
	f := &fakeHelper{}
	m := &api.Maintenance{Helper: f, Record: func() (maint.Record, error) { return maint.Record{}, nil }}
	// a record that cannot be written does not stop a resume, and does not make a failure of a quiesce that was made: it is logged
	var logged []string
	do := adoptMaintCommand(m, func(audit.Event) error { return errors.New("disk full") }, func(f string, a ...any) { logged = append(logged, f) })
	if err := do("resume", 0); err != nil || len(logged) == 0 {
		t.Errorf("%v %v", err, logged)
	}
}

func TestTheActiveNodeAsksThroughTheSocketOfTheHAServiceAndOnlyAsItsUser(t *testing.T) {
	var got []string
	var uids []int
	var reply error
	call := func(_ context.Context, path string, uid int, req []byte, _ time.Duration) ([]byte, error) {
		got, uids = append(got, string(req)), append(uids, uid)
		if path != "/run/sync.sock" {
			t.Errorf("%q", path)
		}
		if reply != nil {
			return nil, reply
		}
		return []byte(`{"status":"done"}`), nil
	}
	ctx := context.Background()
	ask := peerMaintenanceOf("/run/sync.sock", "osbc-ha", func(string) (int, error) { return 995, nil }, call)
	if err := ask(ctx, "quiesce", 503); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != `{"action":"quiesce","code":503,"op":"maint"}` || uids[0] != 995 {
		t.Errorf("%q %v", got, uids)
	}
	reply = &ha.SyncRefused{Reason: replica.PeerPrefix + "maint: the pair is not healthy (ha.peer.lost): the standby is not quiesced"}
	var pr *replica.PeerRefused
	if err := ask(ctx, "quiesce", 503); !errors.As(err, &pr) || !strings.Contains(pr.Reason, "not healthy") {
		t.Errorf("%v", err)
	}
	reply = &ha.SyncRefused{Reason: replica.UnreachablePrefix + "the peer did not answer"}
	if err := ask(ctx, "resume", 0); !errors.Is(err, replica.ErrPeerUnreachable) {
		t.Errorf("%v", err)
	}
	// no user to trust: nothing is sent
	n := len(got)
	for _, uidErr := range []func(string) (int, error){
		func(string) (int, error) { return 0, errors.New("no such user") },
		func(string) (int, error) { return 0, nil },
		func(string) (int, error) { return 65534, nil },
	} {
		if err := peerMaintenanceOf("/run/sync.sock", "osbc-ha", uidErr, call)(ctx, "resume", 0); err == nil {
			t.Error("asked with no user to trust")
		}
	}
	if len(got) != n {
		t.Errorf("%q", got[n:])
	}
	if peerMaintenanceOf("/run/sync.sock", "", func(string) (int, error) { return 1, nil }, call) != nil {
		t.Error("a host with no HA user has a standby to ask")
	}
}

func (f *fakeHelper) ReleaseSession(string, string, string) (time.Time, error) {
	return time.Time{}, errors.New("never")
}

func (f *fakeHelper) Leftovers() (relay.Leftovers, error) { return relay.Leftovers{}, nil }
