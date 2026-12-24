// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// What the management service accepts of the status file of the HA service: it is written by a user of its own, so it is read as input.
const (
	// MaxStatusAge is how old the file may be: the service writes it again every ten seconds, so a file older than this means the service is not running (or
	// cannot write), and the reader says the status is unknown.
	MaxStatusAge = time.Minute
	// StatusUnknownID is the alarm for a status that is old, missing or not right: "no conditions" is never assumed from it.
	StatusUnknownID = "ha.status.unknown"

	// MaxStatusSkew is how far in the future the time of the file may be: the writer and the reader are on one host.
	MaxStatusSkew = 5 * time.Second

	maxStatusBytes      = 128 << 10
	maxStatusConditions = 64
	maxStatusDetail     = 1024
	conditionKey        = "ha" // the key of every condition of the node
	maxStatusID         = 64
)

// ErrStatusStale is the error for a status file that is older than MaxStatusAge.
var ErrStatusStale = errors.New("ha: the status file is old: the HA service is not running")

// IsHAAlarm says whether id is one of the alarms the HA service decides: it can raise nothing else.
func IsHAAlarm(id string) bool {
	for _, a := range haAlarmIDs {
		if a == id {
			return true
		}
	}
	return false
}

// ManagedIDs are the alarms the management service raises and clears from the status file.
func ManagedIDs() []string { return append(append([]string(nil), haAlarmIDs...), StatusUnknownID) }

// NodeStatus is what the status file says of the node besides its conditions: its role as the node decided it (active, standby, promoting or unknown) and its term.
type NodeStatus struct {
	Role string
	Term uint64
	// Pair is the pair as the node saw it, when the file says (a service of an older version does not) and is fresh enough for the role to be believed: nil
	// otherwise.
	Pair *PairStatus
}

// ReadStatus reads the conditions the HA service published: a plain file that only its owner can write (a link is not followed, a pipe is not waited for), one
// JSON object of the form StatusFile writes, not older than MaxStatusAge and not from the future, with only ids of the HA alarms and bounded text.
func ReadStatus(path string, now time.Time) ([]alarm.Condition, error) {
	_, c, err := readNode(path, now, -1, MaxStatusAge)
	return c, err
}

// MaxRoleAge is how old the file may be for its role to be believed: the pair decides within seconds, and the service writes the file at least every step, so a
// role that is older than this is "unknown" (the conditions of an older file are still read, up to MaxStatusAge).
const MaxRoleAge = 20 * time.Second

// maxTerm is the largest term taken from a file: one more must not wrap.
const maxTermInFile = 1 << 62

// ReadNode is ReadStatus with the role and the term of the node, for a caller that acts on the role: the file must be the one of the service's user (owner, a
// user id), in a folder of that user that others cannot write to. A file without a role (an older service), one that is older than MaxRoleAge, and a role without a
// term say "unknown" or are refused, so that nothing takes them for the standby.
func ReadNode(path string, now time.Time, owner int) (NodeStatus, []alarm.Condition, error) {
	return ReadNodeMaxAge(path, now, owner, MaxStatusAge)
}

// ReadNodeMaxAge is ReadNode with an age limit of the caller's (at most MaxStatusAge): the helper that quiesces a standby believes a role only when it is this fresh.
func ReadNodeMaxAge(path string, now time.Time, owner int, maxAge time.Duration) (NodeStatus, []alarm.Condition, error) {
	if owner < 0 {
		return NodeStatus{}, nil, errors.New("ha: the user of the service is needed to read its role")
	}
	return readNode(path, now, owner, min(maxAge, MaxStatusAge))
}

func readNode(path string, now time.Time, owner int, maxAge time.Duration) (NodeStatus, []alarm.Condition, error) {
	if owner >= 0 {
		di, err := os.Lstat(filepath.Dir(path))
		if err != nil {
			return NodeStatus{}, nil, err
		}
		if st, ok := di.Sys().(*syscall.Stat_t); !di.IsDir() || !ok || int(st.Uid) != owner || di.Mode().Perm()&0o022 != 0 {
			return NodeStatus{}, nil, errors.New("ha: the status folder is not the service's, or others can write to it")
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the service's status file, checked below
	if err != nil {
		return NodeStatus{}, nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return NodeStatus{}, nil, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); owner >= 0 && (!ok || int(st.Uid) != owner) {
		return NodeStatus{}, nil, errors.New("ha: the status file is not the service's")
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxStatusBytes {
		return NodeStatus{}, nil, errors.New("ha: the status file is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStatusBytes+1))
	if err != nil {
		return NodeStatus{}, nil, err
	}
	if len(b) > maxStatusBytes {
		return NodeStatus{}, nil, errors.New("ha: the status file is too big")
	}
	if err := exactKeys(b, "time", "conditions", "role", "term", "pair"); err != nil {
		return NodeStatus{}, nil, err
	}
	var st struct {
		Time       *time.Time         `json:"time"`
		Conditions *[]alarm.Condition `json:"conditions"`
		Role       *string            `json:"role"`
		Term       *uint64            `json:"term"`
		Pair       *PairStatus        `json:"pair"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	// A field that is not known inside the pair or a condition is of a newer service, and is passed over without a word. So a later field that RESTRICTS something (what
	// the reader must not do, or must not offer) does not go there: an older reader would go on as if there were no restriction. It goes to the top level, whose keys
	// are checked above, so that an older reader refuses the file; or the service raises an alarm for it, which every reader shows.
	if err := dec.Decode(&st); err != nil {
		return NodeStatus{}, nil, fmt.Errorf("ha: the status file is damaged: %s", shorten(err.Error())) // the text of the file is in it
	}
	if _, err := dec.Token(); err != io.EOF {
		return NodeStatus{}, nil, errors.New("ha: the status file has data after the object")
	}
	if st.Time == nil || st.Conditions == nil {
		return NodeStatus{}, nil, errors.New("ha: the status file has no time or no conditions")
	}
	switch age := now.Sub(*st.Time); {
	case age > maxAge:
		return NodeStatus{}, nil, ErrStatusStale
	case age < -MaxStatusSkew:
		return NodeStatus{}, nil, errors.New("ha: the status file is from the future")
	}
	if len(*st.Conditions) > maxStatusConditions {
		return NodeStatus{}, nil, errors.New("ha: the status file has too many conditions")
	}
	for _, c := range *st.Conditions {
		// the node raises its alarms with this key and no other: the alarms it can make are the HA alarms, and the churn it can cause is bounded by that
		if len(c.ID) > maxStatusID || !IsHAAlarm(c.ID) || c.Key != conditionKey || len(c.Detail) > maxStatusDetail {
			return NodeStatus{}, nil, errors.New("ha: the status file has a condition that is not the service's")
		}
	}
	ns := NodeStatus{Role: "unknown"}
	if st.Role != nil {
		if st.Term == nil || *st.Term > maxTermInFile {
			return NodeStatus{}, nil, errors.New("ha: the status file has a role without a usable term")
		}
		switch *st.Role {
		case "active", "standby", "promoting", "unknown":
			ns.Role, ns.Term = *st.Role, *st.Term
		default:
			return NodeStatus{}, nil, errors.New("ha: the status file has a role that is not one")
		}
		if now.Sub(*st.Time) > MaxRoleAge {
			ns = NodeStatus{Role: "unknown"} // a role that is not fresh is not one
		}
	}
	if st.Pair != nil {
		if err := checkPair(st.Pair); err != nil {
			return NodeStatus{}, nil, err
		}
		if ns.Role != "unknown" { // the pair is believed as long as the role is
			age := max(0, now.Sub(*st.Time)).Milliseconds()
			for i := range st.Pair.Peer.Paths {
				if ms := st.Pair.Peer.Paths[i].HeardAgoMS; ms != nil {
					v := *ms + age // the file was written a moment ago: what it says is that much older now
					st.Pair.Peer.Paths[i].HeardAgoMS = &v
				}
			}
			ns.Pair = st.Pair
		}
	}
	return ns, *st.Conditions, nil
}

// shorten cuts a message that quotes the file, so that a hostile file cannot fill a log with it.
func shorten(s string) string {
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}

// exactKeys refuses a document whose top-level keys are not exactly among the allowed ones (spelled so, once each): the decoder takes any case and the last of a
// repeated key.
func exactKeys(b []byte, allowed ...string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("ha: the status file is not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return errors.New("ha: the status file is damaged")
		}
		if seen[k] || !slices.Contains(allowed, k) {
			return errors.New("ha: the status file has a key that is repeated or not the service's")
		}
		seen[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return errors.New("ha: the status file is damaged")
		}
	}
	return nil
}

const (
	maxPairAgoMS  = int64(1) << 40 // about 35 years: a bound, not an age anyone sees
	maxPairReason = 300
)

// checkPair refuses a pair status that the service does not write: each word is one of its words, the paths are the two it has, the times and the reason are
// bounded, so that a file that was tampered with cannot put anything else on the screen of an operator.
func checkPair(p *PairStatus) error {
	bad := func(what string) error {
		return errors.New("ha: the status file has a pair status that is not right: " + what)
	}
	if !slices.Contains([]string{"active", "standby", "unknown"}, p.Peer.Role) {
		return bad("the role of the peer")
	}
	if !slices.Contains([]string{"yes", "no", "unknown"}, p.Peer.Quiesced) {
		return bad("the quiesce state of the peer")
	}
	if len(p.Peer.Paths) > 2 {
		return bad("too many paths")
	}
	seen := map[string]bool{}
	for _, pp := range p.Peer.Paths {
		if (pp.Name != "link" && pp.Name != "second") || seen[pp.Name] {
			return bad("a path")
		}
		seen[pp.Name] = true
		if pp.HeardAgoMS != nil && (*pp.HeardAgoMS < 0 || *pp.HeardAgoMS > maxPairAgoMS) {
			return bad("the age of a heartbeat")
		}
	}
	switch p.Switchover.State {
	case "idle":
		if p.Switchover.Since != nil {
			return bad("an idle switchover has no time")
		}
	case "in_progress", "failed":
		if p.Switchover.Since == nil {
			return bad("a switchover with no time")
		}
	default:
		return bad("the switchover")
	}
	if tk := p.Takeover; tk != nil {
		if !slices.Contains([]string{"offered", "in_progress", "failed"}, tk.State) || (tk.State == "offered") != (tk.Since == nil) || (tk.State != "failed" && tk.Reason != "") || !plainReason(tk.Reason) {
			return bad("the takeover")
		}
	}
	if c := p.LastChange; c != nil && (c.Time.IsZero() || !plainReason(c.Reason)) {
		return bad("the last change")
	}
	return nil
}

// plainReason says whether a reason is short and has nothing in it that a terminal or a page would act on.
func plainReason(s string) bool {
	return len(s) <= maxPairReason && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}
