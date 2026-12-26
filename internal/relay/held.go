// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A held session is one without a dialog that the reaper never releases by itself: of an emergency call, not proven to be ended (the signalling service was
// restarted, or the node took the calls over, after it began), or with times that do not agree. It keeps its ports until the relay is restarted, which ends
// the audio of every call, or until a person releases it (Release). Nothing here decides for that person.

// HeldFile is where the reaper publishes them.
const HeldFile = "/run/osbc-reaper/held.json"

// MaxHeldAge is how old the published list may be: the reaper runs every minute.
const MaxHeldAge = 5 * time.Minute

// What a person types to release one session.
const (
	ConfirmRelease          = "CUT THE AUDIO IF IN USE"
	ConfirmReleaseEmergency = "CUT THE 911 AUDIO IF IN USE"
)

// EmergencyWarning is what is said besides about the session of an emergency call.
const EmergencyWarning = "THIS SESSION IS OF AN EMERGENCY (911) CALL. If the call is still up, a caller and a dispatcher stop hearing each other."

// The bounds of the published list, and with them of its size (maxHeldFile): a Call-ID byte is two bytes of JSON at most, and the rest of an entry is
// under 1 KiB.
const (
	maxHeld       = 5000
	maxHeldCallID = 1024
	maxHeldPorts  = 64
	maxHeldFile   = maxHeld*(2*maxHeldCallID+1024) + 4096
)

// HeldSession is what a person needs to judge one.
type HeldSession struct {
	CallID     string    `json:"call_id"`
	Created    time.Time `json:"created_at"`
	LastSignal time.Time `json:"last_signal_at,omitzero"`
	LastPacket time.Time `json:"last_packet_at,omitzero"`
	Ports      []int     `json:"ports,omitempty"`
	Emergency  bool      `json:"emergency,omitempty"`
}

// HeldList is the published list, the oldest session first. Total is how many there are, listed or not; NotJudged how many sessions without a dialog the
// relay could not be asked about.
type HeldList struct {
	Version   int           `json:"version"`
	Time      time.Time     `json:"time"`
	Total     int           `json:"total"`
	NotJudged int           `json:"not_judged,omitempty"`
	Sessions  []HeldSession `json:"sessions"`
}

// NoMarkWarning is said wherever a session is shown or released: the label is set on calls that the SBC knew to be 911 calls, and only on those.
const NoMarkWarning = "No emergency mark on a session does not prove that its call is not a 911 call."

// SeenMark names a session as a person was shown it: when the relay made it and when its last packet had come (0: none), in Unix seconds. A release
// asks for it, so that what is released is what was looked at.
func SeenMark(created, lastPacket time.Time) string {
	sec := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.Unix()
	}
	return fmt.Sprintf("%d-%d", sec(created), sec(lastPacket))
}

var seenRe = regexp.MustCompile(`^([0-9]{1,12})-([0-9]{1,12})$`)

// ValidSeen says whether mark has the form of a SeenMark.
func ValidSeen(mark string) bool { return seenRe.MatchString(mark) }

// asShown refuses a session that is not the one of the mark, or that has had a packet since.
func asShown(s Session, mark string) error {
	m := seenRe.FindStringSubmatch(mark)
	if m == nil {
		return Refuse("say which session you were shown (its seen mark, in media sessions), nothing was released")
	}
	created, _ := strconv.ParseInt(m[1], 10, 64)
	packet, _ := strconv.ParseInt(m[2], 10, 64)
	if s.Created.Unix() != created {
		return Refuse("this is not the session that was shown (it was made at another time): look at media sessions again, nothing was released")
	}
	if !s.LastPacket.IsZero() && s.LastPacket.Unix() > packet {
		return Refuse("a media packet has come since the session was shown, so it may be in use: look at media sessions again, nothing was released")
	}
	return nil
}

// Find gives the session with this Call-ID.
func (l HeldList) Find(callID string) (HeldSession, bool) {
	for _, s := range l.Sessions {
		if s.CallID == callID {
			return s, true
		}
	}
	return HeldSession{}, false
}

// ValidCallID says whether a Call-ID can be typed to choose a session: printable ASCII with no space, at most 1024 bytes.
func ValidCallID(id string) bool {
	return id != "" && len(id) <= maxHeldCallID && !strings.ContainsFunc(id, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// PublishHeld writes the list, readable by everyone: the oldest maxHeld sessions whose Call-ID can be typed.
func PublishHeld(path string, l HeldList) error {
	l.Version, l.Total = 1, len(l.Sessions)
	all := slices.Clone(l.Sessions)
	all = slices.DeleteFunc(all, func(s HeldSession) bool { return !ValidCallID(s.CallID) })
	slices.SortStableFunc(all, func(a, b HeldSession) int { return a.Created.Compare(b.Created) })
	all = all[:min(len(all), maxHeld)]
	for i := range all {
		all[i].Ports = all[i].Ports[:min(len(all[i].Ports), maxHeldPorts)]
	}
	l.Sessions = all
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".held-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	err = tmp.Chmod(0o644)
	if err == nil {
		_, err = tmp.Write(b.Bytes())
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// ErrHeldStale is a list that the reaper has not renewed.
var ErrHeldStale = errors.New("relay: the list of held sessions is stale")

// ReadHeld reads the published list: a plain file that only its owner can write, of a sane size, not older than MaxHeldAge and not from the future.
func ReadHeld(path string, now time.Time) (HeldList, error) {
	var l HeldList
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the reaper's file, checked below
	if err != nil {
		return l, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return l, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxHeldFile {
		return l, errors.New("relay: the list of held sessions is not a plain file that only its owner can write")
	}
	dec := json.NewDecoder(io.LimitReader(f, maxHeldFile))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil || l.Version != 1 {
		return HeldList{}, errors.New("relay: the list of held sessions is damaged")
	}
	// what it names is printed on terminals and handed to commands: the writer is another user
	if slices.ContainsFunc(l.Sessions, func(s HeldSession) bool { return !ValidCallID(s.CallID) }) {
		return HeldList{}, errors.New("relay: the list of held sessions has a Call-ID that is none")
	}
	switch age := now.Sub(l.Time); {
	case age > MaxHeldAge:
		return HeldList{}, ErrHeldStale
	case age < -time.Minute:
		return HeldList{}, errors.New("relay: the list of held sessions is from the future")
	}
	return l, nil
}

// ErrNotReleased marks a release that was refused: nothing was released.
var ErrNotReleased = errors.New("relay: nothing was released")

type notReleased struct{ text string }

func (e notReleased) Error() string        { return e.text }
func (e notReleased) Is(target error) bool { return target == ErrNotReleased }

// Refuse is an error that is ErrNotReleased.
func Refuse(format string, a ...any) error { return notReleased{fmt.Sprintf(format, a...)} }

// Release releases the one session a person chose and confirmed, which cuts its audio if it is in use. It is refused for a session whose call the
// signalling service holds a dialog of (dialogs, looked at again just before the release; `calls end` is for that), when the dialogs or the session
// cannot be read, on the standby of a pair, without the phrase for what the session is, and when the session is not the one the person was shown (seen, a
// SeenMark) or has had a packet since. A packet or a new call with the same Call-ID between the last look and the release is not seen. It returns the
// session as it was.
func Release(ctx context.Context, rl Relay, dialogs func(context.Context) (map[string]bool, error), callID, phrase, seen string) (Session, error) {
	if phrase != ConfirmRelease && phrase != ConfirmReleaseEmergency {
		return Session{}, Refuse("this cuts the audio of the session if it is still in use: confirm with %q (an emergency session: %q)", ConfirmRelease, ConfirmReleaseEmergency)
	}
	noDialog := func() error {
		held, err := dialogs(ctx)
		if err != nil {
			return Refuse("the dialogs of the signalling service cannot be listed, so nothing was released: %v", err)
		}
		if held[callID] {
			return Refuse("the SBC holds a call with this Call-ID: end it with calls end, nothing was released")
		}
		return nil
	}
	if err := noDialog(); err != nil {
		return Session{}, err
	}
	if foreign, err := rl.Foreign(ctx); err != nil || foreign > 0 {
		return Session{}, Refuse("the media relay holds sessions of the other node of the pair, or does not say: release on the active node, nothing was released")
	}
	// the session is asked about before and after the second look at the dialogs: the last answer is just before the release
	look := func() (Session, error) {
		s, err := rl.Query(ctx, callID)
		if err != nil {
			return Session{}, Refuse("the media relay does not give this session, so nothing was released: %v", err)
		}
		switch {
		case s.Emergency && phrase != ConfirmReleaseEmergency:
			return Session{}, Refuse("%s Nothing was released. To release it all the same, confirm with %q", EmergencyWarning, ConfirmReleaseEmergency)
		case !s.Emergency && phrase != ConfirmRelease:
			return Session{}, Refuse("this session is not of an emergency call: confirm with %q, nothing was released", ConfirmRelease)
		}
		return s, asShown(s, seen)
	}
	if _, err := look(); err != nil {
		return Session{}, err
	}
	if err := noDialog(); err != nil { // a call may have been set up in the moment since the first look
		return Session{}, err
	}
	s, err := look()
	if err != nil {
		return Session{}, err
	}
	if err := rl.Delete(ctx, callID); err != nil {
		return Session{}, fmt.Errorf("relay: the session was not released: %w", err)
	}
	ids, err := rl.List(ctx)
	if err != nil {
		return s, fmt.Errorf("relay: the release was asked, and whether the session is gone is not known: %w", err)
	}
	if slices.Contains(ids, callID) {
		return s, errors.New("relay: the relay said that it released the session, and still has it")
	}
	return s, nil
}
