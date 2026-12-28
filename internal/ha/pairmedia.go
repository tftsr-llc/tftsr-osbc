// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// What a node knows of the media sessions on the standby (docs/HA-REPLICATION.md, "Every session on both nodes"), and what follows from it: a person who asks for a
// switchover is told how many calls would lose their audio, and the node waits a short time before a stop or a change of its settings. A takeover after a failure
// never waits for any of it: a call with no audio is better than no SBC.

// PairMedia is whether the standby's media relay holds every call that is up: complete, incomplete (Missing calls would have no audio after a takeover, Emergency of
// them are emergency calls or may be), or not_compared (nothing says: the two nodes were not compared in the last half minute, or the standby is of a version that
// does not do it).
type PairMedia struct {
	State     string `json:"state"`
	Missing   int    `json:"missing"`
	Emergency int    `json:"emergency"`
}

// The states of PairMedia.
const (
	MediaComplete    = "complete"
	MediaIncomplete  = "incomplete"
	MediaNotCompared = "not_compared"
)

func pairMedia(known bool, missing, emergency int) PairMedia {
	switch {
	case !known:
		return PairMedia{State: MediaNotCompared}
	case missing > 0:
		return PairMedia{State: MediaIncomplete, Missing: missing, Emergency: emergency}
	}
	return PairMedia{State: MediaComplete}
}

// SetPeerMedia is what the standby reported to this node, the active one (sessionsync.go): not known when it reported nothing lately.
func (n *Node) SetPeerMedia(known bool, missing, emergency int) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	n.peerMedia = pairMedia(known, missing, emergency)
	n.peerReports = n.peerReports || known
}

// SetPeerCompares notes that the standby compares the sessions: from now on one that reports no number holds a planned switchover.
func (n *Node) SetPeerCompares() {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	n.peerReports = true
}

// SetSessionsKept is how many sessions stay on this standby because nothing proves that their calls have ended (sessionsync.go).
func (n *Node) SetSessionsKept(kept int) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	n.kept = kept
}

func (n *Node) sessionsKept() int {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	return n.kept
}

// forgetPeerMedia is for a node that is not active: it is told nothing, and what it was told before is of another time.
func (n *Node) forgetPeerMedia() {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	n.peerMedia, n.peerReports = PairMedia{}, false
}

// media is the state of the standby's sessions as this node knows it, and whether a standby that says nothing is one that has said something before.
func (n *Node) media(role Role) (m PairMedia, reports bool) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	switch role {
	case Active:
		m, reports = n.peerMedia, n.peerReports
	case Standby:
		m = pairMedia(n.compared, n.missing[0], n.missing[1])
	}
	if m.State == "" {
		m.State = MediaNotCompared
	}
	return m, reports
}

// SwitchoverPhrase is what a person types to hand the role over although that many calls lose their audio (-1: it is not known how many).
func SwitchoverPhrase(calls int) string {
	switch {
	case calls < 0:
		return "CALLS MAY LOSE THEIR AUDIO"
	case calls == 1:
		return "1 CALL LOSES ITS AUDIO"
	}
	return strconv.Itoa(calls) + " CALLS LOSE THEIR AUDIO"
}

var switchoverPhraseRe = regexp.MustCompile(`^(CALLS MAY LOSE THEIR AUDIO|1 CALL LOSES ITS AUDIO|[0-9]{1,6} CALLS LOSE THEIR AUDIO)$`)

// IsSwitchoverPhrase says whether s has the form of SwitchoverPhrase: what a person typed goes into the audit log, and on to the node, only if it has.
func IsSwitchoverPhrase(s string) bool { return switchoverPhraseRe.MatchString(s) }

// confirmed says whether the phrase covers that many calls: it names as many, or a few more (some may have ended since it was shown; a tenth, at least 3). A far larger
// number was not read from a refusal and would pass for ever.
func confirmed(phrase string, calls int) bool {
	if phrase == SwitchoverPhrase(calls) {
		return true
	}
	word, _, _ := strings.Cut(phrase, " ")
	said, err := strconv.Atoi(word)
	return err == nil && calls > 0 && said >= calls && said-calls <= max(3, calls/10) && phrase == SwitchoverPhrase(said)
}

// leftoverWait bounds how long the relay is asked for a switchover: the request over the control socket has ten seconds, and a forwarded one eight.
const leftoverWait = 4 * time.Second

// leftovers asks the relay about sessions without a call record. It is asked before the lock of the node is taken, so that a slow relay holds up no
// decision, and only on the active node: the sessions of a standby are copies, and it hands nothing over.
func (n *Node) leftovers() relay.Leftovers {
	if n.Leftovers == nil || n.State().Role != Active {
		return relay.Leftovers{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), leftoverWait)
	defer cancel()
	return n.Leftovers(ctx)
}

// mediaHolds is why a planned switchover is not made now (nil: nothing is against it, or the person said the phrase).
func (n *Node) mediaHolds(phrase string, left relay.Leftovers) error {
	m, reports := n.media(Active)
	// Sessions without a call record are in no comparison with the standby: they are asked for together with what the standby lacks
	if left != (relay.Leftovers{}) {
		var loss AudioLoss
		switch {
		case m.State == MediaIncomplete:
			loss = AudioLoss{Calls: m.Missing, Emergency: m.Emergency}
		case m.State == MediaNotCompared && reports:
			loss = AudioLoss{Calls: -1, Emergency: -1}
		}
		if loss = loss.WithLeftovers(false, NodeStatus{}, left); !loss.Confirmed(phrase) {
			return fmt.Errorf("%s. To hand the role over all the same, confirm with %q", loss, loss.Phrase())
		}
		return nil
	}
	switch {
	case m.State == MediaIncomplete && !confirmed(phrase, m.Missing):
		sos := ""
		if m.Emergency > 0 {
			sos = fmt.Sprintf(", %d of them emergency calls (or it is not known that they are not)", m.Emergency)
		}
		return fmt.Errorf("the standby does not have the media of %d calls that are up%s: it loads them by itself, try again in half a minute. To hand the role over all the same, confirm with %q",
			m.Missing, sos, SwitchoverPhrase(m.Missing))
	case m.State == MediaNotCompared && reports && !confirmed(phrase, -1): // a standby that never reported is of an older version: an upgrade must be able to go on
		return fmt.Errorf("it is not known now whether the standby has the media of all calls that are up: try again in half a minute. To hand the role over all the same, confirm with %q", SwitchoverPhrase(-1))
	}
	return nil
}

// RequestSwitchoverConfirmed is RequestSwitchover for a person who typed the phrase that the refusal named (empty: none was typed).
func (n *Node) RequestSwitchoverConfirmed(phrase string) error {
	left := n.leftovers()
	now := n.Now()
	p := n.Peers.Peer(now)
	n.mu.Lock()
	defer n.mu.Unlock()
	until, since, failed := n.switchUntil, n.switchSince, n.switchFailed
	// new settings that wait only for the media of the calls: the person who confirms lets them go on, and the standby may have started on new addresses already
	held, link, second := "", false, false
	if n.setHeld && n.setSum != "" {
		held, link, second = n.setSum, n.setLink, n.setSecond
	}
	if err := n.askSwitchoverLocked(now, p, switchoverWait, link, second); err != nil {
		return err
	}
	if err := n.mediaHolds(phrase, left); err != nil { // the last question, so that nobody confirms a switchover that is refused for another reason
		n.switchUntil, n.switchSince, n.switchFailed = until, since, failed
		return err
	}
	if m, _ := n.media(Active); m.State == MediaIncomplete && n.Logf != nil {
		n.Logf("osbc-ha: the switchover goes on with %d calls whose media the standby does not have, as a person confirmed", m.Missing)
	}
	n.setAsk, n.setFailed = held, "" // an operator's request: settings that failed may be tried again
	return nil
}

// How long a stop of the service (also a shutdown of the machine) waits for the standby to have the media of all calls. It cannot ask anybody, so it then goes on:
// the commands of an operator that stop the node ask for the phrase before they get here (audioloss.go).
const stopMediaWait = 10 * time.Second

// holdStop returns a context that ends when ctx does, but up to `most` later while calls that are up would lose their audio by it.
func holdStop(ctx context.Context, missing func() int, most time.Duration, logf func(string, ...any)) (context.Context, context.CancelFunc) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		defer cancel()
		n := missing()
		if n == 0 {
			return
		}
		logf("osbc-ha: %d calls have no media on the standby yet: the stop waits for it, %s at most", n, most)
		end := time.Now().Add(most)
		for ; n > 0 && time.Now().Before(end); n = missing() {
			time.Sleep(100 * time.Millisecond)
		}
		if n > 0 {
			logf("osbc-ha: the stop goes on: %d calls lose their audio", n)
		}
	})
	return out, func() { stop(); cancel() }
}

// missingAtStop is how many calls a hand-over would cost now: none on a node that does not hold the role, or whose peer is not there to take it.
func (n *Node) missingAtStop() int {
	n.mu.Lock()
	active := n.pub.Role == Active
	n.mu.Unlock()
	if p := n.Peers.Peer(n.Now()); !active || p.Role != Standby || !p.OnLink && !p.OnSecond {
		return 0
	}
	m, _ := n.media(Active)
	return m.Missing
}
