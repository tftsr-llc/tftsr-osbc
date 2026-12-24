// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestRecordingHoldsNoMoreThanItsShareOfThePorts(t *testing.T) {
	b := &PortBudget{Total: 80} // it may hold 40, and 30 for calls that are not emergency calls
	for i := 0; i < 7; i++ {
		if err := b.Room(false); err != nil {
			t.Fatal(i, err)
		}
		if err := b.take(strconv.Itoa(i), 4); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := b.Room(false); !errors.Is(err, ErrPorts) {
		t.Fatalf("28 of 30 held and an ordinary call gets 4 more: %v", err)
	}
	for i := 7; i < 10; i++ {
		if err := b.Room(true); err != nil {
			t.Fatal(i, err)
		}
		if err := b.take(strconv.Itoa(i), 4); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := b.Room(true); !errors.Is(err, ErrPorts) || b.Held() != 40 || b.Max() != 40 {
		t.Fatalf("held %d: %v", b.Held(), err)
	}
	if err := b.take("one more", 4); !errors.Is(err, ErrPorts) || b.Held() != 40 {
		t.Fatalf("held %d: %v", b.Held(), err)
	}
	b.split("0", []string{"0-1", "0-2"})
	b.free("0-1")
	if b.Held() != 38 {
		t.Fatalf("held %d after one of two legs is gone", b.Held())
	}
	b.free("0-2")
	b.free("0-2") // twice is once
	if b.Held() != 36 || b.Room(true) != nil {
		t.Fatalf("held %d", b.Held())
	}
}

func TestAQuarterOfThePortsIsKeptForNewCalls(t *testing.T) {
	now, used, fail := time.Unix(1000, 0), 71, error(nil)
	b := &PortBudget{Total: 100, Now: func() time.Time { return now }, InUse: func() (int, error) { return used, fail }}
	if err := b.Room(true); err != nil {
		t.Fatal(err)
	}
	if err := b.take("a", 4); err != nil {
		t.Fatal(err)
	}
	if err := b.Room(true); !errors.Is(err, ErrPorts) {
		t.Fatalf("75 of 100 are in use, and the count is not made up to date with what was taken since: %v", err)
	}
	used, now = 60, now.Add(3*time.Second)
	if err := b.Room(true); err != nil {
		t.Fatal(err)
	}
	fail, now = errors.New("no table"), now.Add(3*time.Second)
	if err := b.Room(true); err != nil {
		t.Fatalf("ports that cannot be counted stop recording: %v", err)
	}
	if st := (&Service{Ports: b}).Stats(); !st.PortsUnknown || st.PortsFull {
		t.Fatalf("the status does not say that the ports cannot be counted: %+v", st)
	}
	fail, now = nil, now.Add(3*time.Second)
	if st := (&Service{Ports: b}).Stats(); st.PortsUnknown {
		t.Fatalf("they can be counted again: %+v", st)
	}
	var none *PortBudget
	if none.Room(false) != nil || none.take("a", 4) != nil || none.Held() != 0 || none.Max() != 0 {
		t.Fatal("no budget is no bound")
	}
	none.free("a")
	none.split("a", []string{"b", "c"})
}
