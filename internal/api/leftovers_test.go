// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

type leftoverHelper struct {
	applyspool.Maintainer
	l   relay.Leftovers
	err error
}

func (h leftoverHelper) Leftovers() (relay.Leftovers, error) { return h.l, h.err }

// What the helper cannot be asked is not known, and so is audio at risk.
func TestTheSessionsWithoutACallRecordAreNotKnownWhenTheHelperCannotSay(t *testing.T) {
	unknown := relay.Leftovers{Sessions: -1}
	ok := relay.Leftovers{Sessions: 2, Emergency: 1}
	if got := (&Maintenance{Helper: leftoverHelper{l: ok}}).Leftovers(); got != ok {
		t.Errorf("%+v", got)
	}
	if got := (&Maintenance{Helper: leftoverHelper{err: errors.New("late")}}).Leftovers(); got != unknown {
		t.Errorf("%+v", got)
	}
	if got := (&Maintenance{}).Leftovers(); got != unknown {
		t.Errorf("no helper: %+v", got)
	}
	m := &Maintenance{Helper: leftoverHelper{l: ok}}
	m.busy.Lock()
	defer m.busy.Unlock()
	if got := m.Leftovers(); got != unknown {
		t.Errorf("busy: %+v", got)
	}
}
