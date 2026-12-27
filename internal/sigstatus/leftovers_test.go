// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

type talkingRelay struct {
	ids []string
	now time.Time
}

func (r talkingRelay) List(context.Context) ([]string, error) { return r.ids, nil }
func (r talkingRelay) Query(context.Context, string) (relay.Session, error) {
	return relay.Session{Created: r.now.Add(-time.Hour), LastPacket: r.now, PacketKnown: true}, nil
}
func (r talkingRelay) Delete(context.Context, string) error { return errors.New("never") }
func (r talkingRelay) Foreign(context.Context) (int, error) { return 0, nil }

func TestTheAudioOfSessionsWithoutADialogIsAskedOfTheRelay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	unit := func(state string, err error) Run {
		return func(name string, args ...string) ([]byte, error) {
			if name != "systemctl" || strings.Join(args, " ") != "show rtpengine -p ActiveState" {
				t.Fatal(name, args)
			}
			return []byte("ActiveState=" + state + "\n"), err
		}
	}
	open := func() (relay.Relay, error) { return talkingRelay{[]string{"call", "left"}, now}, nil }
	rpc := fakeRPC([]string{"call"}, 1)
	for name, c := range map[string]struct {
		run  Run
		open func() (relay.Relay, error)
		want int
	}{
		"one leftover":                  {unit("active", nil), open, 1},
		"systemd does not say":          {unit("", errors.New("no")), open, 1},
		"no relay runs":                 {unit("inactive", nil), open, 0},
		"the relay failed":              {unit("failed", nil), open, 0},
		"its control port is not known": {unit("active", nil), func() (relay.Relay, error) { return nil, errors.New("no file") }, -1},
	} {
		if got := LeftoverAudio(context.Background(), c.run, rpc, c.open, now); got != (relay.Leftovers{Sessions: c.want}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
