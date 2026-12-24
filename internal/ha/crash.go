// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A service that crashed is started again within a fraction of a second (packaging/sbc/osbc-ha.service), so that its peer does not power it off. That must not keep a
// service that crashes again and again in the role: it says that it is a standby each time, and node 2 leaves the role to a node 1 that it hears. So node 1 leaves
// it to node 2 after a crash, for the time that node 2 needs to take it.

const (
	crashAlarmFor = 10 * time.Minute // how long a crash stays an alarm
	maxCrashTimes = 20
	crashHead     = "crashes-v1"
)

// CrashMemory says how the services before this one ended.
type CrashMemory interface {
	Crashed() bool        // the last one ended without a word, or that is not known
	Why() string          // why it is not known (empty: it is)
	Times() []time.Time   // when the service came back from a crash, of the last crashAlarmFor
	Clean() error         // this one ends in order
	PeerLeads(bool) error // whether the peer was last heard as the active node
}

// CrashNote is the file, in /run: the id of this start of the machine, whether a service runs, and the times.
type CrashNote struct {
	path, boot string
	crashed    bool
	why        string
	times      []time.Time

	mu    sync.Mutex // Clean comes from another goroutine than the steps
	led   bool       // the peer was last heard as the active node
	ended bool
}

const crashRuns, crashEnded, crashLed = "run", "ended", "peer-active"

// OpenCrashNote reads the note and writes that a service runs. A note that is missing or of another start of the machine is "no crash". When it cannot be read or
// written, or is damaged, nobody knows, and that counts as a crash: a wait of some seconds that is not needed is better than a loop that nobody sees.
func OpenCrashNote(path, boot string, now time.Time) *CrashNote {
	c := readCrashNote(path, boot, now)
	if err := c.write(crashRuns); err != nil && c.why == "" {
		// the note may go on saying what it says now, so the next start would not know of a crash of this one: this one does not go by it either
		c.why = "the note of it cannot be written: " + oneLine(err.Error())
		if !c.crashed {
			c.count(now)
		}
	}
	return c
}

func readCrashNote(path, boot string, now time.Time) *CrashNote {
	c := &CrashNote{path: path, boot: boot}
	s, err := readPairRecord(path)
	f := strings.Fields(s)
	switch {
	case boot == "":
		c.why = "the id of this start of the machine is not known"
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		c.why = "the note of it cannot be read: " + oneLine(err.Error())
	case len(f) < 3 || f[0] != crashHead || f[2] != crashRuns && f[2] != crashEnded:
		c.why = "the note of it is damaged"
	case f[1] == boot:
		c.crashed = f[2] == crashRuns
		for _, v := range f[3:] {
			c.led = c.led || v == crashLed
			sec, err := strconv.ParseInt(v, 10, 64)
			if at := time.Unix(sec, 0); err == nil && now.Sub(at) >= 0 && now.Sub(at) < crashAlarmFor {
				c.times = append(c.times, at)
			}
		}
	}
	c.count(now)
	return c
}

func (c *CrashNote) count(now time.Time) {
	if c.crashed = c.crashed || c.why != ""; c.crashed {
		c.times = append(c.times, now)
	}
	c.times = c.times[max(0, len(c.times)-maxCrashTimes):]
}

func (c *CrashNote) write(what string) error {
	if c.boot == "" {
		return nil
	}
	d, err := openDir(filepath.Dir(c.path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	b := crashHead + " " + c.boot + " " + what
	if c.led {
		b += " " + crashLed
	}
	for _, at := range c.times {
		b += " " + strconv.FormatInt(at.Unix(), 10)
	}
	return replaceFile(d, filepath.Base(c.path), b+"\n")
}

// Crashed says whether the service before this one ended without a word, or that is not known.
func (c *CrashNote) Crashed() bool { return c.crashed }

// Why says why it is not known how the service before this one ended (empty: it is known).
func (c *CrashNote) Why() string { return c.why }

// Times are the crashes that count for the alarm.
func (c *CrashNote) Times() []time.Time { return c.times }

// Clean writes that this service ends in order.
func (c *CrashNote) Clean() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	return c.write(crashEnded)
}

// PeerLeads notes whether the peer was last heard as the active node, when that changes.
func (c *CrashNote) PeerLeads(led bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || c.led == led {
		return nil
	}
	c.led = led
	err := c.write(crashRuns)
	if err != nil {
		c.led = !led // it is tried again
	}
	return err
}

// A standby whose service crashes again and again is slowed down: each start writes to the journal, and nothing depends on it while its peer is active. A node that is
// active, or that may have to take the role, is always started at once.
const (
	crashLoopMany = 10
	crashLoopWait = 2 * time.Second
)

// CrashWait says how long osbc-ha waits before it starts the service, by the note of the ones before.
func CrashWait(path string, now time.Time) time.Duration { return crashWait(path, bootID(), now) }

func crashWait(path, boot string, now time.Time) time.Duration {
	if c := readCrashNote(path, boot, now); c.crashed && c.led && c.why == "" && len(c.times) >= crashLoopMany {
		return crashLoopWait
	}
	return 0
}

// noteLeads tells the note who is active. A process that has not listened for the dead time knows nothing of a peer that it does not hear: what the one before it
// knew stays.
func (n *Node) noteLeads(now time.Time, p Peer, seen bool) {
	if n.Crashes == nil || !seen && now.Sub(n.start) < n.Dead {
		return
	}
	err := n.Crashes.PeerLeads(seen && p.Role == Active && n.role != Active)
	if err != nil && !n.leadsBad {
		n.logf("osbc-ha: it could not be noted whether node %d is active: %s", n.PeerID, oneLine(err.Error()))
	}
	n.leadsBad = err != nil
}

// noteEnd is for a service that was asked to end, or ends for new settings: that is no crash, whatever goes wrong until it has ended. So it is written when the end
// begins: systemd kills a service that takes too long to stop.
func (s *Service) noteEnd() {
	if s.Node.Off != nil { // the service may be away for long, and nobody listens meanwhile
		if err := s.Node.Off.End(); err != nil {
			s.Logf("osbc-ha: the note that the other node is confirmed powered off could not be taken away: %s", oneLine(err.Error()))
		}
	}
	if s.Node.Crashes == nil {
		return
	}
	if err := s.Node.Crashes.Clean(); err != nil {
		s.Logf("osbc-ha: it could not be noted that this service was asked to end: %s", oneLine(err.Error()))
	}
}

// givesWay says whether node 1 leaves the role to node 2 after a crash (says), and whether it still waits for that (waits). It says so for the dead time in which it
// takes no role, and one more. Then the other one could not take it, and node 1 may, but only a dead time later: so long may the other one believe the last word,
// also when both paths have gone since. When the other one says that it cannot (no gateway, quiesced), node 1 does not wait. Once this process has heard the other one as
// the active node there is nothing to leave to it: when a switchover then gives the role to node 1, that word would make the other one take it back, and both be active.
func (n *Node) givesWay(now time.Time) (says, waits bool) {
	if n.role != Standby || n.ID > n.PeerID || n.peerLed || n.Crashes == nil || !n.Crashes.Crashed() {
		return false, false
	}
	d := now.Sub(n.start)
	return d < 2*n.Dead, d < 3*n.Dead
}

func (n *Node) crashAlarm(now time.Time) string {
	if n.Crashes == nil {
		return ""
	}
	t := n.Crashes.Times()
	if len(t) == 0 || now.Sub(t[len(t)-1]) >= crashAlarmFor {
		return ""
	}
	if why := n.Crashes.Why(); why != "" {
		return fmt.Sprintf("it is not known how the HA service of node %d ended before it started at %s (%s), so that start counts as one after a crash", n.ID, t[len(t)-1].UTC().Format(time.TimeOnly+" UTC"), why)
	}
	many := "once"
	switch {
	case len(t) >= maxCrashTimes: // the note keeps no more
		many = fmt.Sprintf("at least %d times", len(t))
	case len(t) > 1:
		many = fmt.Sprintf("%d times", len(t))
	}
	return fmt.Sprintf("the HA service of node %d ended without being stopped, %s within %s (the last time it was back at %s)", n.ID, many, crashAlarmFor, t[len(t)-1].UTC().Format(time.TimeOnly+" UTC"))
}
