// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

func withAlarms(r *rig, st *alarm.ReplicaState) {
	r.s.Alarms = func() alarm.ReplicaState { return *st }
}

func TestTheActiveNodeSendsTheAlarmStateAfterTheConfigurationAndOnlyWhenItChanged(t *testing.T) {
	r := newRig(t)
	st := &alarm.ReplicaState{Next: 10}
	withAlarms(r, st)
	r.step()
	if r.ops() != "offer,apply,alarms" {
		t.Fatalf("%s", r.ops())
	}
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,alarms" {
		t.Fatalf("an unchanged state was sent again: %s", r.ops())
	}
	st.Next = 11
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,alarms,alarms" {
		t.Fatalf("a changed state was not sent: %s", r.ops())
	}
	r.now = r.now.Add(ReofferEvery + time.Second)
	r.step()
	if got := r.ops(); got != "offer,apply,alarms,alarms,offer,apply,alarms" {
		t.Fatalf("not sent again after a while: %s", got)
	}
}

func TestAnAlarmStateIsNotSentByANodeThatIsNotActive(t *testing.T) {
	r := newRig(t)
	withAlarms(r, &alarm.ReplicaState{Next: 10})
	r.role = "standby"
	r.step()
	r.roleErr = errors.New("stale")
	r.role = "active"
	r.step()
	if len(r.calls) != 0 {
		t.Fatalf("%s", r.ops())
	}
}

func TestAFailedAlarmSendIsTriedAgainAndRaisesNoAlarmOfItsOwn(t *testing.T) {
	r := newRig(t)
	withAlarms(r, &alarm.ReplicaState{Next: 10})
	fail := true
	r.answer = func(op string) ([]byte, error) {
		if op == "alarms" && fail {
			return nil, errors.New(UnreachablePrefix + "no answer")
		}
		return []byte(`{"status":"ok"}`), nil
	}
	r.step()
	for i := 0; i < 20; i++ {
		r.now = r.now.Add(5 * time.Second)
		r.step()
	}
	if c := r.s.Conditions(); len(c) != 0 {
		t.Fatalf("alarms %+v", c)
	}
	fail = false
	n := len(r.calls)
	r.now = r.now.Add(time.Minute)
	r.step()
	if len(r.calls) != n+1 || r.ops()[len(r.ops())-6:] != "alarms" {
		t.Fatalf("it was not tried again: %s", r.ops())
	}
}

func TestTheAlarmStateGoesWithoutTheConfigurationBeingPushedAgain(t *testing.T) {
	r := newRig(t)
	st := &alarm.ReplicaState{Next: 10}
	withAlarms(r, st)
	r.step()
	st.Acks = []alarm.AckNote{{ID: "license.grace", By: "ann", At: r.now}}
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,alarms,alarms" {
		t.Fatalf("%s", r.ops())
	}
}
