// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"strings"
	"testing"
)

// heldPair is an active node's status file as it says it: the standby heard, with these media.
func heldPair(peer, quiesced string, up bool, m *PairMedia) NodeStatus {
	return NodeStatus{Role: "active", Pair: &PairStatus{Media: m, Peer: PairPeer{Role: peer, Quiesced: quiesced, Paths: []PairPath{{Name: "link", Up: up}, {Name: "second"}}}}}
}

func TestWhatAStopOfTheNodeCostsInAudio(t *testing.T) {
	complete := &PairMedia{State: MediaComplete}
	for name, c := range map[string]struct {
		pair  bool
		node  NodeStatus
		calls int
		want  AudioLoss
	}{
		"single, idle":                  {false, NodeStatus{}, 0, AudioLoss{}},
		"single, calls":                 {false, NodeStatus{}, 4, AudioLoss{Calls: 4, Emergency: -1}},
		"single, count not known":       {false, NodeStatus{}, -1, AudioLoss{Calls: -1, Emergency: -1}},
		"the standby":                   {true, NodeStatus{Role: "standby"}, -1, AudioLoss{}},
		"handover confirmed":            {true, heldPair("standby", "no", true, complete), 9, AudioLoss{}},
		"some missing":                  {true, heldPair("standby", "no", true, &PairMedia{State: MediaIncomplete, Missing: 3, Emergency: 1}), 9, AudioLoss{Calls: 3, Emergency: 1}},
		"not compared":                  {true, heldPair("standby", "no", true, &PairMedia{State: MediaNotCompared}), 9, AudioLoss{Calls: -1, Emergency: -1}},
		"not compared, no calls":        {true, heldPair("standby", "no", true, &PairMedia{State: MediaNotCompared}), 0, AudioLoss{}},
		"no media said":                 {true, heldPair("standby", "no", true, nil), 9, AudioLoss{Calls: -1, Emergency: -1}},
		"the standby is not heard":      {true, heldPair("standby", "no", false, complete), 9, AudioLoss{Calls: 9, Emergency: -1}},
		"the peer is not a standby":     {true, heldPair("unknown", "unknown", true, complete), 9, AudioLoss{Calls: 9, Emergency: -1}},
		"the standby is quiesced":       {true, heldPair("standby", "yes", true, complete), 9, AudioLoss{Calls: 9, Emergency: -1}},
		"no standby and no calls":       {true, heldPair("unknown", "unknown", false, nil), 0, AudioLoss{}},
		"the HA service says nothing":   {true, NodeStatus{Role: "unknown"}, 2, AudioLoss{Calls: 2, Emergency: -1}},
		"nothing is said of the calls":  {true, NodeStatus{Role: "unknown"}, -1, AudioLoss{Calls: -1, Emergency: -1}},
		"an active node with no pair":   {true, NodeStatus{Role: "active"}, 2, AudioLoss{Calls: 2, Emergency: -1}},
		"taking the role, calls are up": {true, NodeStatus{Role: "promoting"}, 2, AudioLoss{Calls: 2, Emergency: -1}},
	} {
		if got := HandoverAudioLoss(c.pair, c.node, c.calls); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

func TestARestartOfTheRelayCostsEveryCallOfTheNodeThatCarriesThem(t *testing.T) {
	for name, c := range map[string]struct {
		pair  bool
		node  NodeStatus
		calls int
		want  AudioLoss
	}{
		"idle":                    {true, heldPair("standby", "no", true, nil), 0, AudioLoss{}},
		"the standby":             {true, NodeStatus{Role: "standby"}, 3, AudioLoss{}},
		"a complete standby":      {true, heldPair("standby", "no", true, &PairMedia{State: MediaComplete}), 3, AudioLoss{Calls: 3, Emergency: -1}},
		"single":                  {false, NodeStatus{}, 3, AudioLoss{Calls: 3, Emergency: -1}},
		"single, count not known": {false, NodeStatus{}, -1, AudioLoss{Calls: -1, Emergency: -1}},
	} {
		if got := RelayRestartAudioLoss(c.pair, c.node, c.calls); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

func TestThePhraseForAudioThatIsLost(t *testing.T) {
	if l := (AudioLoss{}); !l.None() || l.Phrase() != "" || !l.Confirmed("") {
		t.Errorf("%+v", l)
	}
	l := AudioLoss{Calls: 3, Emergency: 1}
	if l.None() || l.Phrase() != "3 CALLS LOSE THEIR AUDIO" {
		t.Errorf("%q", l.Phrase())
	}
	for said, ok := range map[string]bool{"": false, "yes": false, "2 CALLS LOSE THEIR AUDIO": false, "3 CALLS LOSE THEIR AUDIO": true, "4 CALLS LOSE THEIR AUDIO": true, "CALLS MAY LOSE THEIR AUDIO": false} {
		if l.Confirmed(said) != ok {
			t.Errorf("%q: %v", said, !ok)
		}
	}
	for want, x := range map[string]AudioLoss{
		"3 calls lose their audio, 1 of them emergency (911) calls, or not known not to be":      l,
		"3 calls lose their audio; how many of them are emergency (911) calls is not known":      {Calls: 3, Emergency: -1},
		"calls may lose their audio; how many, and how many emergency (911) calls, is not known": {Calls: -1, Emergency: -1},
		"2 calls lose their audio, none of them emergency (911) calls":                           {Calls: 2, Emergency: 0},
	} {
		if x.String() != want {
			t.Errorf("%q, want %q", x.String(), want)
		}
	}
	if r := l.Refusal(); !strings.Contains(r, `confirm with "3 CALLS LOSE THEIR AUDIO"`) {
		t.Errorf("%q", r)
	}
}

// A phrase with a count far above the calls there are is not one that a refusal named: it would pass for ever.
func TestAPhraseWithATooLargeCountIsNotTaken(t *testing.T) {
	for _, c := range []struct {
		calls, said int
		ok          bool
	}{{3, 3, true}, {3, 6, true}, {3, 7, false}, {3, 999999, false}, {200, 220, true}, {200, 221, false}} {
		if got := (AudioLoss{Calls: c.calls}).Confirmed(SwitchoverPhrase(c.said)); got != c.ok {
			t.Errorf("%d calls, said %d: %v", c.calls, c.said, got)
		}
	}
}
