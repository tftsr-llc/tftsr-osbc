// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func TestTheHAAlarmsFollowTheStatusOfTheService(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	conds, configured, herr := []alarm.Condition{{ID: "ha.peer.lost", Detail: "no heartbeat"}, {ID: "ha.path.lost", Key: "second"}}, true, error(nil)
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.HA = func() ([]alarm.Condition, bool, error) { return conds, configured, herr }
	})
	active := func() string {
		var cs []alarm.Condition
		for _, a := range e.Active() {
			cs = append(cs, alarm.Condition{ID: a.ID, Key: a.Key})
		}
		return ids(cs)
	}
	_ = h.srv.SyncAlarms()
	if got := active(); got != "ha.path.lost/second,ha.peer.lost" {
		t.Fatalf("%s", got)
	}
	// the status goes old or unreadable: what was raised stays (it is not known to be over), and the unknown status is itself an alarm
	herr = ha.ErrStatusStale
	_ = h.srv.SyncAlarms()
	if got := active(); got != "ha.path.lost/second,ha.peer.lost,ha.status.unknown" {
		t.Fatalf("%s", got)
	}
	herr = errors.New("permission denied")
	_ = h.srv.SyncAlarms()
	if got := active(); got != "ha.path.lost/second,ha.peer.lost,ha.status.unknown" {
		t.Fatalf("%s", got)
	}
	// the service is back and says one thing is over
	conds, herr = conds[:1], nil
	_ = h.srv.SyncAlarms()
	if got := active(); got != "ha.peer.lost" {
		t.Fatalf("%s", got)
	}
	// a node that is not in a pair has none of these, and what an earlier configuration raised ends
	configured = false
	_ = h.srv.SyncAlarms()
	if got := active(); got != "" {
		t.Fatalf("%s", got)
	}
	// and a node that is not in a pair does not raise an unknown status, whatever the file says
	herr = ha.ErrStatusStale
	_ = h.srv.SyncAlarms()
	if got := active(); got != "" {
		t.Fatalf("%s", got)
	}
}

func TestTheReplicationAlarmsAreRaisedAndClearedFromTheSender(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	conds := []alarm.Condition{{ID: "ha.replica.refused", Detail: "this node is not the standby"}}
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.Replica = func() []alarm.Condition { return conds }
	})
	active := func() string {
		var out []string
		for _, a := range e.Active() {
			out = append(out, a.ID)
		}
		return strings.Join(out, ",")
	}
	_ = h.srv.SyncAlarms()
	if got := active(); got != "ha.replica.refused" {
		t.Fatalf("%s", got)
	}
	conds = []alarm.Condition{{ID: "ha.replica.behind", Detail: "x"}}
	_ = h.srv.SyncAlarms()
	if got := active(); got != "ha.replica.behind" {
		t.Fatalf("%s", got)
	}
	conds = nil
	_ = h.srv.SyncAlarms()
	if got := active(); got != "" {
		t.Fatalf("%s", got)
	}
}

func TestAReplicaAlarmOfAnEarlierRunEndsWhenReplicationIsOff(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Sync([]string{"ha.replica.refused"}, []alarm.Condition{{ID: "ha.replica.refused", Detail: "old"}}); err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e }) // no Replica: replication is off
	_ = h.srv.SyncAlarms()
	if len(e.Active()) != 0 {
		t.Fatalf("%+v", e.Active())
	}
}
