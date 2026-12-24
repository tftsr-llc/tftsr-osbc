// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// A restart that is planned (a commit, an upgrade, a person) waits for a moment without a call that is being set up: such a call has no dialog that could be kept, and
// its caller hears nothing more. It waits only so long, because a busy SBC never has that moment by itself.
const (
	// QuietWait is how long it waits for ordinary calls. Most calls that are answered at all are answered in it, and it keeps a commit well below a minute.
	QuietWait = 20 * time.Second
	// UrgentWait is how long it waits while a call to 911, or one with an emergency marker, is being set up: a PSAP that is busy answers late, and most
	// callers have been answered or have hung up by then.
	UrgentWait = 60 * time.Second
	// refuseAfter is when new calls begin to be refused (503, Retry-After), so that the moment comes. Never a call to 911.
	refuseAfter = 10 * time.Second
	drainPoll   = 500 * time.Millisecond
	// DrainFile is what the last wait came to. It names no call.
	DrainFile = "/run/kamailio/osbc-drain.json"
)

// Drained is what a wait before a restart came to.
type Drained struct {
	Time          time.Time `json:"time"` // when the wait was over
	WaitedSeconds float64   `json:"waited_seconds"`
	// Up is the number of calls that are up, Cut of those that were still being set up, and so end with the restart. CutUrgent of them are calls to 911 or have
	// an emergency marker.
	Up        int `json:"up"`
	Cut       int `json:"cut"`
	CutUrgent int `json:"cut_urgent,omitempty"`
}

// list has the service write the listing of its calls to a file of the folder, and reads it.
func (s *Store) list(dump func(path string) error, name string) ([]*Call, error) {
	// The service appends to the file, and writes nothing when it has no call: it finds an empty one, with the rights this gives it.
	if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	err := s.write(name, nil)
	if err == nil {
		err = dump(filepath.Join(s.Dir, name))
	}
	if err != nil {
		return nil, err
	}
	b, _, err := s.read(name, s.Now())
	if err != nil {
		return nil, err
	}
	calls, _ := parseCopy(b)
	return calls, nil
}

// Drain waits for a moment without a call that is being set up. refuse has the script refuse new calls. An error is that the service does not answer: there is
// nothing to wait for.
func (s *Store) Drain(ctx context.Context, dump func(path string) error, refuse func() error, sleep func(time.Duration)) (Drained, error) {
	defer func() { _ = os.Remove(filepath.Join(s.Dir, "drain")) }()
	start := s.Now()
	refused := false
	for {
		calls, err := s.list(dump, "drain")
		if err != nil {
			return Drained{}, err
		}
		d := Drained{Time: s.Now()}
		for _, c := range calls {
			switch {
			case c.up():
				d.Up++
			case c.State < stateAnswered:
				d.Cut++
				if c.Vars["urgent"] == "1" {
					d.CutUrgent++
				}
			}
		}
		waited := d.Time.Sub(start)
		d.WaitedSeconds = float64(waited.Milliseconds()) / 1000
		limit := QuietWait
		if d.CutUrgent > 0 {
			limit = UrgentWait
		}
		if d.Cut == 0 || waited >= limit || ctx.Err() != nil {
			return d, nil //nolint:nilerr // told to stop waiting: what it knows by then is the answer
		}
		if waited >= refuseAfter && !refused {
			refused = refuse() == nil
		}
		sleep(drainPoll)
	}
}

// Dump is the service's own listing of its calls.
func Dump(rpc binrpc.RPC) func(path string) error {
	return func(path string) error {
		_, err := rpc("dlg.dump_file", path)
		return err
	}
}

// Refuse has the script refuse new calls until the service has restarted (or two minutes have passed: the table forgets it).
func Refuse(rpc binrpc.RPC) func() error {
	return func() error {
		_, err := rpc("htable.seti", "restart", "soon", 1)
		return err
	}
}
