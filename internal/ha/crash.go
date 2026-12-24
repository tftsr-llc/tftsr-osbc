// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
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
	Crashed() bool      // the last one ended without a word
	Times() []time.Time // when the service came back from a crash, of the last crashAlarmFor
	Clean() error       // this one ends in order
}

// CrashNote is the file, in /run: the id of this start of the machine, whether a service runs, and the times. It is a hint: with none a node that crashed waits as
// after any start.
type CrashNote struct {
	path, boot string
	crashed    bool
	times      []time.Time
}

// OpenCrashNote reads the note and writes that a service runs. What is missing, damaged or of another start of the machine is "no crash".
func OpenCrashNote(path, boot string, now time.Time) *CrashNote {
	c := &CrashNote{path: path, boot: boot}
	s, err := readPairRecord(path)
	f := strings.Fields(s)
	if err == nil && boot != "" && len(f) >= 3 && f[0] == crashHead && f[1] == boot {
		c.crashed = f[2] == "run"
		for _, v := range f[3:] {
			sec, err := strconv.ParseInt(v, 10, 64)
			if at := time.Unix(sec, 0); err == nil && now.Sub(at) >= 0 && now.Sub(at) < crashAlarmFor {
				c.times = append(c.times, at)
			}
		}
		if c.crashed {
			c.times = append(c.times, now)
		}
		c.times = c.times[max(0, len(c.times)-maxCrashTimes):]
	}
	_ = c.write("run")
	return c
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
	for _, at := range c.times {
		b += " " + strconv.FormatInt(at.Unix(), 10)
	}
	return replaceFile(d, filepath.Base(c.path), b+"\n")
}

// Crashed says whether the service before this one ended without a word.
func (c *CrashNote) Crashed() bool { return c.crashed }

// Times are the crashes that count for the alarm.
func (c *CrashNote) Times() []time.Time { return c.times }

// Clean writes that this service ends in order.
func (c *CrashNote) Clean() error { return c.write("ended") }

// noteEnd is for the end of the service: one that was asked for, or for new settings, is no crash.
func (s *Service) noteEnd(err error) {
	if s.Node.Crashes == nil || (err != nil && !errors.Is(err, ErrSettingsChanged)) {
		return
	}
	if err := s.Node.Crashes.Clean(); err != nil {
		s.Logf("osbc-ha: it could not be noted that this service ends in order: %s", oneLine(err.Error()))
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
	many := "once"
	switch {
	case len(t) >= maxCrashTimes: // the note keeps no more
		many = fmt.Sprintf("at least %d times", len(t))
	case len(t) > 1:
		many = fmt.Sprintf("%d times", len(t))
	}
	return fmt.Sprintf("the HA service of node %d ended without being stopped, %s within %s (the last time it was back at %s)", n.ID, many, crashAlarmFor, t[len(t)-1].UTC().Format(time.TimeOnly+" UTC"))
}
