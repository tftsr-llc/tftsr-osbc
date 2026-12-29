// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// A restart that is planned (a commit, an upgrade, a person) waits for a moment without a call that is being set up: such a call has no dialog that could be kept, and
// its caller hears nothing more. It waits only so long, because a busy SBC never has that moment by itself.
const (
	// QuietWait is how long it waits for ordinary calls. Most calls that are answered at all are answered in it, and it keeps a commit well below a minute.
	QuietWait = 20 * time.Second
	// UrgentWait is how long it waits for a call to 911, or one with an emergency marker, from the moment it is seen: a PSAP that is busy answers late, and most
	// callers have been answered or have hung up by then. One that comes late in the wait has the same time.
	UrgentWait = 60 * time.Second
	// LongestWait is the end of the wait whatever comes: on a busy SBC there is always one more. The unit and the limits of a commit are made for it.
	LongestWait = 150 * time.Second
	// refuseAfter is when new calls begin to be refused (503, Retry-After), so that the moment comes. Never a call to 911.
	refuseAfter = 10 * time.Second
	drainPoll   = 500 * time.Millisecond
	// RefuseFor is how long new calls are refused when the service does not restart after all: longer than the wait.
	RefuseFor = 3 * time.Minute
	// DrainFile is what the last wait came to. It names no call.
	DrainFile = "/run/kamailio/osbc-drain.json"
)

// Drained is what a wait before a restart came to.
type Drained struct {
	Time          time.Time `json:"time"` // when the wait was over
	WaitedSeconds float64   `json:"waited_seconds"`
	// Up is the number of calls that are up, Cut of those that were still being set up, and so end with the restart: their callers are told 503. CutUrgent of them
	// are calls to 911 or have an emergency marker.
	Up        int `json:"up"`
	Cut       int `json:"cut"`
	CutUrgent int `json:"cut_urgent,omitempty"`
}

// list has the service write the listing of its calls to a file of the folder, and reads it.
func (s *Store) list(dump func(path string) error, name string) ([]*Call, error) {
	// The service appends to the file, and writes nothing when it has no call: it finds one, with the rights this gives it, that says when it was made.
	if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	err := s.write(name, []byte(copyHead+strconv.FormatFloat(s.up(), 'f', 2, 64)+"\n"))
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
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return nil, errors.New("the listing of the calls is not whole")
	}
	_, b, _ = bytes.Cut(b, []byte("\n")) // the first line is this program's
	calls, _ := parseCopy(b)
	return calls, nil
}

// Service is what a wait asks of the signalling service.
type Service struct {
	// Dump has it write the listing of its calls to a path.
	Dump func(path string) error
	// Refuse has it refuse new calls.
	Refuse func() error
	// Reject has it answer an INVITE that waits for its answer with 503, so that the caller, or the carrier, tries another way at once.
	Reject func(callID, cseq string) error
	// Looking says how many calls wait for the answer of the location server. They have no dialog yet, and only an emergency call waits for one. It may be nil.
	Looking func() (int, error)
	// Allow lets new calls in again, after a look that had them refused. It may be nil.
	Allow func() error
	// Settled says that the calls which ring have just been waited for (Settle): the stop waits for no ordinary one again.
	Settled bool
	// Over says that there is nothing to wait for any more: the other node of the pair is the active one now, or the host goes down. It may be nil.
	Over func() bool
}

// Drain waits for a moment without a call that is being set up. An error is that the service does not answer: there is nothing to wait for.
func (s *Store) Drain(ctx context.Context, sv Service, sleep func(time.Duration)) (Drained, error) {
	defer func() { _ = os.Remove(filepath.Join(s.Dir, "drain")) }()
	start := s.Now()
	refused := false
	seen := map[place]time.Time{} // the emergency calls that are being set up, since when
	if sv.Settled && sv.Refuse != nil {
		refused = sv.Refuse() == nil // one that came now would not be waited for, and cut
	}
	for {
		// asked before the calls: one that gets its dialog in between is in the listing
		looking := 0
		if sv.Looking != nil {
			looking, _ = sv.Looking()
		}
		calls, err := s.list(sv.Dump, "drain")
		if err != nil {
			return Drained{}, err
		}
		d := Drained{Time: s.Now()}
		waited := d.Time.Sub(start)
		wait := !sv.Settled && waited < QuietWait
		var cut []*Call
		for _, c := range calls {
			switch {
			case c.up():
				d.Up++
			case c.State < stateAnswered:
				d.Cut++
				cut = append(cut, c)
				if c.Vars["urgent"] == "1" {
					d.CutUrgent++
					at := place{c.Entry, c.ID}
					if _, is := seen[at]; !is {
						seen[at] = d.Time
					}
					wait = wait || d.Time.Sub(seen[at]) < UrgentWait && waited < LongestWait
				}
			}
		}
		d.Cut, d.CutUrgent = d.Cut+looking, d.CutUrgent+looking
		wait = wait || looking > 0 && waited < LongestWait
		d.WaitedSeconds = float64(waited.Milliseconds()) / 1000
		if d.Cut > 0 && sv.Over != nil && sv.Over() {
			return d, nil // the addresses may be on the other node by now, so nobody is told from here
		}
		if d.Cut == 0 || !wait || ctx.Err() != nil {
			for _, c := range cut {
				_ = sv.Reject(c.CallID, c.Vars["init_cseq"]) // one that was answered or has ended meanwhile is not there any more
			}
			return d, nil //nolint:nilerr // told to stop waiting: what it knows by then is the answer
		}
		if waited >= refuseAfter && !refused {
			refused = sv.Refuse() == nil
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

// Talk is the service behind its control socket. The script refuses new calls until it has restarted, or until the table forgets it (RefuseFor).
func Talk(rpc binrpc.RPC) Service {
	return Service{
		Dump:    Dump(rpc),
		Looking: func() (int, error) { return looking(rpc) },
		Refuse: func() error {
			_, err := rpc("htable.seti", "restart", "soon", 1)
			return err
		},
		Allow: func() error {
			_, err := rpc("htable.delete", "restart", "soon")
			return err
		},
		Reject: func(callID, cseq string) error {
			_, err := rpc("tm.reply_callid", 503, "Service Unavailable", callID, cseq, rand.Text(), "Retry-After: 1\r\n", "")
			return err
		},
	}
}

// lookupTable is the calls that were handed to a worker for the location server, lookupWaits the value of one that still waits (the script's lostq).
const (
	lookupTable = "lostq"
	lookupWaits = 1
	// noSuchTable is the htable module's answer for a table the script does not have.
	noSuchTable = "No such htable"
)

func looking(rpc binrpc.RPC) (int, error) {
	values, err := rpc("htable.dump", lookupTable)
	var fault *binrpc.Fault
	if errors.As(err, &fault) && fault.Reason == noSuchTable { // the service answered: it has no such table, so no call is routed by location
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case binrpc.Struct:
			for _, m := range x {
				if m.Name == "value" && m.Value == int64(lookupWaits) {
					n++
				}
				walk(m.Value, depth+1)
			}
		}
	}
	for _, v := range values {
		walk(v, 0)
	}
	return n, nil
}

// End has the service end a call, with a BYE to both sides.
func End(rpc binrpc.RPC) func(entry int, id int64) error {
	return func(entry int, id int64) error {
		_, err := rpc("dlg.end_dlg", entry, int(id))
		return err
	}
}
