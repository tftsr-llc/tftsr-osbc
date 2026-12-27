// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"errors"
	"strings"
)

// A forced upgrade goes on although it is not known whether the media relay carries audio (docs/UPGRADE.md, "Forced upgrade"). A person chooses it, reads
// its risks and types ForcePhrase. It passes over nothing that is known: counted calls and sessions with recent audio are waited for as always.

// ForcePhrase is what a person types to accept the risks of a forced upgrade.
const ForcePhrase = "CUT ANY 911 AUDIO AND UPGRADE"

// ForceRiskLines are the risks in plain words, shown on every surface before the phrase is taken. The web page has the same (internal/gui).
var ForceRiskLines = []string{
	"FORCED UPGRADE. Read these risks before you accept them:",
	"- It cannot be known whether calls, including 911 calls, have audio right now: the media relay does not say.",
	"- Restarting the media relay cuts whatever audio it carries, 911 calls included.",
	"- New calls, 911 included, are refused while the upgrade runs.",
	"- Calls that are counted as up, and sessions of the media relay known to have recent audio, are still waited for.",
	"- If you also chose to end the calls that are left after the wait, they are ENDED then, 911 calls included.",
	"- When it ends, and also if the upgrade does not complete, check that the SBC and its audio work: make a test call.",
}

// ForceRisks is the risks and how they are accepted.
func ForceRisks() string {
	return strings.Join(ForceRiskLines, "\n") + "\nTo accept these risks, type: " + ForcePhrase
}

// ErrRelayUnknown is matched by the refusal of an upgrade that only a forced one would get past.
var ErrRelayUnknown = errors.New("upgrade: it is not known whether the media relay carries audio")

type relayUnknown struct{ error }

func (relayUnknown) Is(target error) bool { return target == ErrRelayUnknown }

// RelayUnknown marks err as such a refusal and leaves its words as they are.
func RelayUnknown(err error) error { return relayUnknown{err} }

// ErrAudioSeen is matched by the refusal of an upgrade for sessions that had audio when the relay last said, and that it has not said since they ended.
var ErrAudioSeen = errors.New("upgrade: the media relay had sessions with audio and has not said since that they ended")

type audioSeen struct{ error }

func (audioSeen) Is(target error) bool { return target == ErrAudioSeen }

// AudioSeen marks err as such a refusal and leaves its words as they are.
func AudioSeen(err error) error { return audioSeen{err} }
