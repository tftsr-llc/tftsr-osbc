// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"testing"
	"time"
)

// A server can take many seconds to go off after its controller has taken the order. A fence that gives up before that is a failed one, and
// the pair has no active node until the next try although the peer is off.
func TestAPeerThatTakesLongToGoOffIsFenced(t *testing.T) {
	const slow = 25 // reads, a second apart, that still say the peer is on
	on := func(state, off string) []string {
		l := make([]string, 0, slow+1)
		for range slow {
			l = append(l, state)
		}
		return append(l, off)
	}
	ipmi := newFencer(t, &fakeIPMI{status: on("Chassis Power is on", "Chassis Power is off")})
	redfish, _ := newRedfishFencer(t, &fakeRedfish{states: on("On", "Off")})
	pve, _ := newPVEFencer(t, &fakePVE{states: on("running", "stopped")})
	for name, f := range map[string]interface{ Fence(context.Context) error }{"ipmi": ipmi, "redfish": redfish, "proxmox": pve} {
		if err := f.Fence(context.Background()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The reads must fit in the time of the whole fence, with room for the identity and the order before them.
func TestTheReadsOfTheFenceFitInItsTime(t *testing.T) {
	if d := time.Duration(fenceChecks) * fencePause; d > fenceTotalTime-fenceCommandTime {
		t.Fatalf("%s of reads do not fit in a fence of %s", d, fenceTotalTime)
	}
}
