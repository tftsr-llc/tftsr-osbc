// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Memory is what the HA service keeps for its next start, for a person who looks for the reason why a node waited or took over (the support bundle). The codes made
// with the key of the pair are left out: they say nothing to a person, and a guess of the key could be tried on them. Whether a note counts is for the service alone.
type Memory struct {
	Epoch      uint64            `json:"epoch,omitempty"`       // of the last start
	Heard      *MemoryHeard      `json:"heard,omitempty"`       // the pair has formed
	PeerOff    *MemoryPeerOff    `json:"peer_off,omitempty"`    // the peer is confirmed off
	LastActive *MemoryLastActive `json:"last_active,omitempty"` // this node is or was the active one
	Crashes    *MemoryCrashes    `json:"crashes,omitempty"`
}

// MemoryHeard says which parts of the record of the pair are filled in, not whether they are of the addresses of now.
type MemoryHeard struct {
	Machine bool `json:"machine"` // the machine behind the fence
	Link    bool `json:"link"`
	Second  bool `json:"second"`
}

// MemoryPeerOff is who said that the peer is off, and how long the machine ran when this node last heard nobody.
type MemoryPeerOff struct {
	Boot   string `json:"boot"`
	How    string `json:"how"`
	Uptime int64  `json:"uptime_seconds"`
}

// MemoryLastActive is the last time this node wrote that it is active.
type MemoryLastActive struct {
	Boot string    `json:"boot"`
	At   time.Time `json:"at"`
}

// MemoryCrashes is the note of the crashes since the machine started.
type MemoryCrashes struct {
	Boot       string      `json:"boot"`
	Running    bool        `json:"running"`     // the service runs, or it crashed
	PeerActive bool        `json:"peer_active"` // the peer was active after a crash
	Times      []time.Time `json:"times,omitempty"`
}

// MemoryFiles are the files of the service, each with what puts it into a Memory.
var MemoryFiles = []struct {
	Path string
	Put  func(m *Memory, text string) error
}{
	{"/var/lib/osbc-ha/epoch", (*Memory).putEpoch},
	{"/var/lib/osbc-ha/peer-heard", (*Memory).putHeard},
	{"/run/osbc-ha/peer-off", (*Memory).putPeerOff},
	{"/run/osbc-ha/last-active", (*Memory).putLastActive},
	{"/run/osbc-ha/crashes", (*Memory).putCrashes},
}

var errMemoryDamaged = errors.New("it is damaged, or of another release")

// bootOK says whether s can be the id of a start of the machine: nothing else is repeated.
func bootOK(s string) bool {
	return len(s) <= 36 && strings.Trim(s, "0123456789abcdefghijklmnopqrstuvwxyz-") == "" && s != ""
}

func unixTime(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return time.Unix(n, 0).UTC(), err == nil && n > 0 && n < 1<<40
}

func (m *Memory) putEpoch(text string) error {
	n, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return errMemoryDamaged
	}
	m.Epoch = n
	return nil
}

func (m *Memory) putHeard(text string) error {
	if !pairRecordRe.MatchString(text) {
		return errMemoryDamaged
	}
	f := strings.Fields(text)
	m.Heard = &MemoryHeard{Machine: f[2] != notProven, Link: f[3] != notProven, Second: f[4] != notProven}
	return nil
}

func (m *Memory) putPeerOff(text string) error {
	f := strings.Fields(text)
	if len(f) != 6 || f[0] != offHead || !bootOK(f[1]) || f[3] != offHand && f[3] != offController {
		return errMemoryDamaged
	}
	n, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil {
		return errMemoryDamaged
	}
	m.PeerOff = &MemoryPeerOff{Boot: f[1], How: f[3], Uptime: n}
	return nil
}

func (m *Memory) putLastActive(text string) error {
	f := strings.Fields(text)
	if len(f) != 3 || f[0] != activeNoteHead || !bootOK(f[1]) {
		return errMemoryDamaged
	}
	at, ok := unixTime(f[2])
	if !ok {
		return errMemoryDamaged
	}
	m.LastActive = &MemoryLastActive{Boot: f[1], At: at}
	return nil
}

func (m *Memory) putCrashes(text string) error {
	f := strings.Fields(text)
	if len(f) < 3 || len(f) > 4+maxCrashTimes || f[0] != crashHead || !bootOK(f[1]) || f[2] != crashRuns && f[2] != crashEnded {
		return errMemoryDamaged
	}
	c := &MemoryCrashes{Boot: f[1], Running: f[2] == crashRuns, PeerActive: slices.Contains(f[3:], crashLed)}
	for _, v := range f[3:] {
		if at, ok := unixTime(v); ok {
			c.Times = append(c.Times, at)
		} else if v != crashLed {
			return errMemoryDamaged
		}
	}
	m.Crashes = c
	return nil
}
