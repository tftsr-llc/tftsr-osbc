// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"fmt"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The audio that an operator's action would cut (docs/HA-REPLICATION.md, "Actions that would cut audio"): no call drops unless a person ends it or a BYE arrives,
// so every way an operator has to do such a thing asks for the phrase first. Whatever is not known counts as audio that would be lost.

// AudioLoss is how many calls that are up would lose their audio, and how many of them are emergency calls or may be. -1: not known. The zero value: none.
type AudioLoss struct {
	Calls, Emergency int
	// Leftovers is how many of the calls are sessions of the media relay without a call record that carry audio (relay.CountLeftovers), and SOS says
	// that one of those is marked as of an emergency call: then the 911 phrase is asked for.
	Leftovers int
	SOS       bool
}

// None says that no audio is lost.
func (l AudioLoss) None() bool { return l.Calls == 0 }

// Phrase is what a person types to go on; empty when nothing is lost.
func (l AudioLoss) Phrase() string {
	if l.None() {
		return ""
	}
	if l.SOS {
		return relay.ConfirmReleaseEmergency
	}
	return SwitchoverPhrase(l.Calls)
}

// Confirmed says whether what a person typed covers the loss: nothing is lost, or the phrase names as many calls, or a few more (confirmed).
func (l AudioLoss) Confirmed(phrase string) bool {
	if l.SOS {
		return phrase == relay.ConfirmReleaseEmergency
	}
	return l.None() || confirmed(phrase, l.Calls)
}

// IsAudioPhrase says whether s has the form of a Phrase: only then does what a person typed go into the audit log.
func IsAudioPhrase(s string) bool { return IsSwitchoverPhrase(s) || s == relay.ConfirmReleaseEmergency }

// WithLeftovers adds the sessions without a call record that carry audio to what an action costs. The standby carries no audio. A hand-over that is as
// good as made does not spare them: the standby is compared over the calls with a record only, so it is not known to hold them.
func (l AudioLoss) WithLeftovers(pair bool, node NodeStatus, s relay.Leftovers) AudioLoss {
	if pair && node.Role == "standby" || s == (relay.Leftovers{}) {
		return l
	}
	l.SOS = s.Emergency > 0
	// a session with no mark does not prove that its call is not a 911 call (relay.NoMarkWarning)
	marked := s.Emergency
	if marked == 0 {
		marked = -1
	}
	switch {
	case s.Sessions < 0:
		l.Calls, l.Emergency = -1, -1
	case l.None():
		l.Calls, l.Emergency, l.Leftovers = s.Sessions, marked, s.Sessions
	default:
		if l.Calls > 0 {
			l.Calls, l.Leftovers = l.Calls+s.Sessions, s.Sessions
		}
		if l.Emergency >= 0 && marked >= 0 {
			l.Emergency += marked
		} else {
			l.Emergency = -1
		}
	}
	return l
}

// String says the loss in words.
func (l AudioLoss) String() string {
	if l.Calls < 0 {
		s := "calls may lose their audio; how many, and how many emergency (911) calls, is not known"
		if l.SOS {
			s += "; a session of an emergency (911) call without a call record carries audio"
		}
		return s
	}
	calls := fmt.Sprintf("%d calls lose their audio", l.Calls)
	if l.Leftovers > 0 {
		calls += fmt.Sprintf(" (%d of them sessions of the media relay without a call record that had audio in the last %d minutes)", l.Leftovers, int(relay.RecentAudio/time.Minute))
	}
	switch {
	case l.Emergency < 0:
		if l.SOS {
			return calls + "; a session without a call record is of an emergency (911) call"
		}
		return calls + "; how many of them are emergency (911) calls is not known"
	case l.Emergency == 0:
		return calls + ", none of them emergency (911) calls"
	}
	return fmt.Sprintf("%s, %d of them emergency (911) calls, or not known not to be", calls, l.Emergency)
}

// Refusal is why an action is not done without the phrase; every surface reads the phrase from `confirm with "..."`.
func (l AudioLoss) Refusal() string {
	return fmt.Sprintf("nothing was done: %s. To go on all the same, confirm with %q", l, l.Phrase())
}

// allOf is the loss of every call that is up (-1: the count is not known).
func allOf(calls int) AudioLoss {
	if calls == 0 {
		return AudioLoss{}
	}
	return AudioLoss{Calls: max(calls, -1), Emergency: -1}
}

// HandoverAudioLoss is what a stop of this node costs (its HA service, or the whole machine). pair says whether this host is a node of a pair, node is what its HA
// service says (the zero value when it says nothing), calls is how many calls are up on this node (-1: not known). A standby carries no audio. The active node
// loses none only when the hand-over is as good as made: a standby that is heard, takes the role (it is not quiesced) and holds the media of every call.
func HandoverAudioLoss(pair bool, node NodeStatus, calls int) AudioLoss {
	if pair && node.Role == "standby" {
		return AudioLoss{}
	}
	p := node.Pair
	if !pair || !StandbyTakesOver(node) {
		return allOf(calls)
	}
	switch m := p.Media; {
	case m != nil && m.State == MediaComplete:
		return AudioLoss{}
	case m != nil && m.State == MediaIncomplete:
		return AudioLoss{Calls: m.Missing, Emergency: m.Emergency}
	case calls == 0:
		return AudioLoss{}
	}
	return AudioLoss{Calls: -1, Emergency: -1}
}

// StandbyTakesOver says whether this node is the active one and a standby is there to take the role when it stops: heard, and not quiesced.
func StandbyTakesOver(node NodeStatus) bool {
	p := node.Pair
	return node.Role == "active" && p != nil && p.Peer.Role == "standby" && p.Peer.Quiesced != "yes" && heardOnAPath(p.Peer)
}

func heardOnAPath(p PairPeer) bool {
	for _, path := range p.Paths {
		if path.Up {
			return true
		}
	}
	return false
}

// RelayRestartAudioLoss is what a restart of the media relay of this node costs: a hand-over does not come into it, the audio of every call it carries is cut.
func RelayRestartAudioLoss(pair bool, node NodeStatus, calls int) AudioLoss {
	if pair && node.Role == "standby" {
		return AudioLoss{}
	}
	return allOf(calls)
}

// CallsUp is how many calls are up as the status of the signalling service says (-1: it cannot be said: no fresh status, or the service does not run, while its
// relay may carry audio all the same).
func CallsUp(statusFile string, now time.Time) int {
	st, err := sigstatus.Read(statusFile, now)
	if err != nil || !st.Kamailio.Active || st.Dialogs == nil || st.Dialogs.Count < 0 || now.Sub(st.Dialogs.Time) > sigstatus.MaxDialogsAge {
		return -1
	}
	return st.Dialogs.Count
}
