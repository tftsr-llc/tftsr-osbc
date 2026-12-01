// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxFile    = maxBlobBytes + 1024
	hostDomain = "TFTSR-OSBC-HOSTID-v1\x00"
	// DefaultFile is where the license file of the host is kept.
	DefaultFile = "/etc/osbc-license/license.lic"
	// DefaultStatusFile is where the root publisher writes the license state for the services that cannot work it out.
	DefaultStatusFile = "/run/osbc-license/status.json"
	// DefaultClockDir is where the clock-rollback guard keeps its key and state (root only; it must survive a reboot, so it is not under /run).
	DefaultClockDir = "/var/lib/osbc-license"
	// DefaultAckDir is where the management service leaves a request to acknowledge a clock rollback for the publisher to take.
	DefaultAckDir = "/var/spool/osbc-license"
	// StateFree is the state of a host with no license file, or with one that was refused: the free tier applies.
	StateFree State = "free"
)

// Where the sources of the host ID are. The machine id is made at installation; the DMI product uuid belongs to the hardware or the
// virtual machine, so cloning a disk image to another machine changes it.
const (
	machineIDFile   = "/etc/machine-id"
	productUUIDFile = "/sys/class/dmi/id/product_uuid"
)

// HostID derives the identifier a license is bound to from this machine. Neither source is exposed: each is hashed with a domain
// string, so the ID reveals neither the machine id (which other software treats as private) nor the hardware uuid.
func HostID() (string, error) {
	return hostIDFrom(func(p string) ([]byte, error) { return readSmall(p, 256) })
}

func hostIDFrom(read func(string) ([]byte, error)) (string, error) {
	mid, err := read(machineIDFile)
	m := strings.TrimSpace(string(mid))
	if err != nil || m == "" {
		return "", errors.New("license: this machine has no machine id (/etc/machine-id)")
	}
	h := sha256.New()
	h.Write([]byte(hostDomain))
	h.Write([]byte("machine-id\x00" + m + "\x00"))
	uuid, err := read(productUUIDFile)
	switch {
	case err == nil:
		if u := strings.ToLower(strings.TrimSpace(string(uuid))); u != "" {
			h.Write([]byte("product-uuid\x00" + u + "\x00"))
		}
	case errors.Is(err, os.ErrNotExist):
		// a machine without a DMI uuid (a container, some hosts): the machine id alone
	default:
		// the hardware id is there and cannot be read (it is readable by root only): leaving it out would give another id to another user,
		// and make an id that can be changed by making the source unreadable
		return "", errors.New("license: the hardware id of this machine cannot be read (run as root): " + err.Error())
	}
	return hex.EncodeToString(h.Sum(nil))[:32], nil
}

// readSmall reads a regular file (no link) of at most max bytes.
func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a fixed or operator-chosen path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	// the size is not asked: files of /sys and /proc say 4096 or 0 whatever they hold, so only what is read counts
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}

// LoadFile reads the license file at path and evaluates it for hostID at now. No file is the free tier (StateFree, no error). A file that is
// not an honest license for this host (another issuer, another host, a bad signature, too large, a link) is an error wrapping ErrInvalid
// together with the free tier, so that a caller that must go on (the helper that renders a configuration) can do so and say why in its log:
// the reason is for local logs and is never shown to SIP peers.
func LoadFile(path string, pub []byte, hostID string, now time.Time) (Status, error) {
	free := Status{State: StateFree, Entitlements: Free()}
	b, err := readTrusted(path, maxFile)
	if errors.Is(err, os.ErrNotExist) {
		return free, nil
	}
	if err != nil {
		return free, invalid("the license file cannot be read: " + err.Error())
	}
	st, err := Evaluate(pub, string(b), hostID, now)
	if err != nil {
		return free, err
	}
	return st, nil
}

// readTrusted is readSmall for a file whose content is trusted because of who can write it: the file and its directory must belong to root
// (or to the user running, for tests and a development machine) and not be writable by group or others, as sshd's StrictModes asks of
// authorized_keys. Without it a user who can write there could put another valid license in its place.
func readTrusted(path string, max int64) ([]byte, error) {
	dir := filepath.Dir(path)
	di, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !di.IsDir() || !trustedOwner(di) || di.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("the directory of the file must be a real directory of root that others cannot write")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // an operator-chosen path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !trustedOwner(fi) || fi.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("the file must be a regular file of root that others cannot write")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}

func trustedOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || int(st.Uid) == os.Geteuid())
}

// PublishMaxAge is how old a published state may be before ReadPublished stops believing it: the publisher runs at boot, when the license
// file changes and every five minutes.
const PublishMaxAge = 20 * time.Minute

// Published is the license state as the root helper's publisher wrote it for the services that cannot work it out (the unprivileged service
// cannot read the hardware id, so it cannot tell which host a license is for).
type Published struct {
	State       State     `json:"state"`
	Edition     string    `json:"edition"`
	MaxSessions int       `json:"max_sessions"` // 0 when Unlimited
	Expires     time.Time `json:"expires,omitzero"`
	GraceEnds   time.Time `json:"grace_ends,omitzero"`
	Checked     time.Time `json:"checked"`
	// Unlimited says the sessions are unlimited (a psap license); UpdatesUntil is the end of the updates a perpetual license includes.
	Unlimited    bool      `json:"unlimited,omitempty"`
	UpdatesUntil time.Time `json:"updates_until,omitzero"`
	// Clock is what the clock-rollback guard says; absent while the clock is fine and was never acknowledged.
	Clock *PublishedClock `json:"clock,omitempty"`
	// TimeSources is what the check of the time configuration says; absent when it is fine, or when the license does not depend on the clock.
	TimeSources *PublishedTimeSources `json:"time_sources,omitempty"`
}

// PublishedClock is the guard's verdict as the status shows it.
type PublishedClock struct {
	Mode          ClockMode `json:"mode"`
	Since         time.Time `json:"since,omitzero"`
	GraceEnds     time.Time `json:"grace_ends,omitzero"`
	BehindSeconds int64     `json:"behind_seconds,omitempty"`
	// GraceUsedSeconds is how much of the grace earlier rollbacks used; it stays used until a synchronised look or an acknowledgement.
	GraceUsedSeconds int64     `json:"grace_used_seconds,omitempty"`
	Tampered         bool      `json:"tampered,omitempty"`
	AckedAt          time.Time `json:"acked_at,omitzero"`
	AckedBy          string    `json:"acked_by,omitempty"`
	// NoLock says the clock decides no licensed feature on this host (a perpetual license, or nothing licensed to take): the clock is wrong, but nothing is
	// switched off (see ClockFor).
	NoLock bool `json:"no_lock,omitempty"`
}

// ClockFor marks rep as exempt when the clock decides no licensed feature of the status st: a perpetual license has no expiry for a clock to extend (its
// covered builds work whatever the date), so the guard still tells the operator that the clock is wrong but never takes a feature away from it. The
// same holds where there is nothing to take (no license, an expired one, a build the license does not cover: their entitlements are the free tier's). What is judged by
// the clock stays guarded: a term license, and a perpetual one in build_grace (the days after a build's release date). No license at all has nothing to
// take away. Call it with the status as the license made it, before WithClock.
func ClockFor(st Status, rep ClockReport) ClockReport {
	rep.Exempt = st.Entitlements.Perpetual && st.State != StateBuildGrace
	return rep
}

// WithClock is st as the clock allows it: a lock takes the licensed features away (the free tier, with the license's own dates still shown); a
// rollback that is still in its grace, a clock that is fine and a host where the clock decides no licensed feature (rep.Exempt, see ClockFor) change nothing.
func WithClock(st Status, rep ClockReport) Status {
	if rep.Mode != ClockLocked || rep.Exempt {
		return st
	}
	st.State, st.Entitlements = StateClockLocked, Free()
	return st
}

// PublishedWithClock is PublishedOf with what the clock guard says.
func PublishedWithClock(st Status, now time.Time, rep ClockReport) Published {
	p := PublishedOf(st, now)
	p.Clock = PublishedClockOf(rep)
	return p
}

// PublishedClockOf is the guard's report as the published state carries it: nil for a clock that is fine and was never acknowledged.
func PublishedClockOf(rep ClockReport) *PublishedClock {
	if rep.Mode == ClockOK && rep.AckedAt.IsZero() && (rep.Used <= 0 || rep.Exempt) {
		return nil
	}
	c := &PublishedClock{Mode: rep.Mode, Tampered: rep.Tampered, AckedBy: rep.AckedBy, NoLock: rep.Exempt}
	if rep.Used > 0 {
		c.GraceUsedSeconds = int64(rep.Used / time.Second)
	}
	if !rep.Since.IsZero() {
		c.Since = rep.Since.UTC()
	}
	if !rep.GraceEnds.IsZero() && !rep.Exempt { // nothing happens at that date for a license the clock cannot lock
		c.GraceEnds = rep.GraceEnds.UTC()
	}
	if !rep.AckedAt.IsZero() {
		c.AckedAt = rep.AckedAt.UTC()
	}
	if rep.Behind > 0 {
		c.BehindSeconds = int64(rep.Behind / time.Second)
	}
	return c
}

// DaysPhrase says a span in whole days, or "less than a day".
func DaysPhrase(d time.Duration) string {
	if n := int64(d / (24 * time.Hour)); n > 0 {
		return strconv.FormatInt(n, 10) + " days"
	}
	return "less than a day"
}

// ClockNotice is what to tell an operator about the clock; empty when the clock is fine.
func ClockNotice(c *PublishedClock) string {
	if c == nil {
		return ""
	}
	if c.Mode == ClockOK {
		if c.GraceUsedSeconds <= 0 || c.NoLock {
			return ""
		}
		used := "less than a day"
		if d := c.GraceUsedSeconds / 86400; d > 0 {
			used = strconv.FormatInt(d, 10)
		}
		return "the system clock was wrong before: " + used + " of the " + strconv.Itoa(int(ClockGrace/(24*time.Hour))) +
			" days of the clock grace are used, and a clock that goes wrong again has that much less. Check time synchronisation, or an administrator can clear it with the ack-clock command."
	}
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	how := " Fix the clock (time synchronisation) or, if it is right now, an administrator can acknowledge it with the ack-clock command."
	behind := ""
	if c.BehindSeconds > 0 {
		behind = "the system clock is " + DaysPhrase(time.Duration(c.BehindSeconds)*time.Second) + " behind the highest time this host has seen"
	}
	if c.Tampered {
		behind = "the record of the highest time this host has seen was missing or damaged"
	}
	if behind == "" {
		behind = "the system clock was behind the highest time this host has seen"
	}
	if c.NoLock {
		return behind + ": the clock decides no licensed feature on this host, so nothing is switched off." + how
	}
	if c.Mode == ClockLocked {
		return behind + ": the grace period is over, so the free tier applies." + how
	}
	end := ""
	if !c.GraceEnds.IsZero() {
		end = " until " + day(c.GraceEnds)
	}
	return behind + ": the system goes on with every feature" + end + ", and then falls back to the free tier." + how
}

// PublishedOf is the state to publish for st, checked at now.
func PublishedOf(st Status, now time.Time) Published {
	p := Published{State: st.State, Edition: st.Entitlements.Edition, MaxSessions: st.Entitlements.MaxSessions, Checked: now.UTC()}
	if st.Entitlements.Unlimited {
		p.Unlimited, p.MaxSessions = true, 0
	}
	if !st.Expires.IsZero() {
		p.Expires = st.Expires.UTC()
	}
	if !st.GraceEnds.IsZero() {
		p.GraceEnds = st.GraceEnds.UTC()
	}
	if !st.UpdatesUntil.IsZero() {
		p.UpdatesUntil = st.UpdatesUntil.UTC()
	}
	return p
}

// Publish writes the state to path (0644, atomically).
func Publish(path string, st Status, now time.Time) error {
	return publishFile(path, PublishedOf(st, now))
}

// PublishWithClock is Publish with what the clock guard says.
func PublishWithClock(path string, st Status, now time.Time, rep ClockReport) error {
	return publishFile(path, PublishedWithClock(st, now, rep))
}

// PublishFull is PublishWithClock with what the check of the time sources says. st is the status as the license made it (the check is for a license
// that depends on the clock), and the clock's report is the one ClockFor marked.
func PublishFull(path string, st Status, now time.Time, rep ClockReport, ts TimeSources) error {
	p := PublishedWithClock(WithClock(st, rep), now, rep)
	p.TimeSources = PublishedTimeSourcesOf(st, ts)
	return publishFile(path, p)
}

func publishFile(path string, p Published) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // the state of a license is not secret
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// ReadPublished reads what Publish wrote, strictly, from a file only root (or the user running) can have written, and not older than
// PublishMaxAge: a service that shows a state nobody has refreshed would tell an operator something that may no longer be true.
func ReadPublished(path string, now time.Time) (Published, error) {
	b, err := readTrusted(path, 4096)
	if err != nil {
		return Published{}, err
	}
	var p Published
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Published{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Published{}, errors.New("data after the document")
	}
	switch p.State {
	case StateFree, StateActive, StateGrace, StateExpired, StateSupportEnded, StateBuildGrace, StateBuildNotCovered, StateClockLocked:
	default:
		return Published{}, errors.New("not a license state")
	}
	if err := p.consistent(); err != nil {
		return Published{}, err
	}
	if p.Checked.IsZero() || now.Sub(p.Checked) > PublishMaxAge || p.Checked.Sub(now) > time.Hour {
		return Published{}, errors.New("the published state is stale")
	}
	return p, nil
}

// knownEditions are the editions a published state may carry: it is printed on terminals and shown in the status, so it is a closed set.
var knownEditions = map[string]bool{EditionBusiness: true, EditionPSAP: true, EditionEvaluation: true, EditionLab: true, EditionEnterprise: true, "community": true}

// consistent refuses a published state that contradicts itself. The file is trusted for who wrote it, but what it says goes to operators'
// screens and to the status, so it is held to the shapes Publish writes.
func (p Published) consistent() error {
	switch {
	case !knownEditions[p.Edition]:
		return errors.New("not an edition")
	case p.MaxSessions < 0 || p.MaxSessions > maxLimit:
		return errors.New("sessions out of range")
	case p.Unlimited && p.MaxSessions != 0:
		return errors.New("unlimited sessions with a number")
	case !p.UpdatesUntil.IsZero() && p.State != StateActive && p.State != StateSupportEnded && p.State != StateBuildGrace && p.State != StateBuildNotCovered && p.State != StateClockLocked:
		return errors.New("an end of updates in a state that has none")
	}
	if err := p.consistentClock(); err != nil {
		return err
	}
	return p.consistentTimeSources()
}

// consistentTimeSources holds the time sources part to the shapes PublishFull writes: a closed set of states, only the directives the check can name.
func (p Published) consistentTimeSources() error {
	c := p.TimeSources
	if c == nil {
		return nil
	}
	switch c.State {
	case TimeSourcesUnexpected:
		if len(c.Offending) == 0 {
			return errors.New("an unexpected time source that is not named")
		}
	case TimeSourcesMissing, TimeSourcesNotChecked:
		if len(c.Offending) != 0 {
			return errors.New("directives named for a state that has none")
		}
	default:
		return errors.New("not a time sources state")
	}
	if len(c.Offending) > maxOffending {
		return errors.New("too many directives named")
	}
	if p.State == StateFree || p.State == StateSupportEnded || p.State == StateBuildNotCovered {
		return errors.New("time sources for a license that the clock decides nothing of")
	}
	seen := map[string]bool{}
	for _, o := range c.Offending {
		if seen[o] {
			return errors.New("a directive named twice")
		}
		seen[o] = true
		if o != "server" && o != "pool" && !otherSourceDirectives[o] {
			return errors.New("not a directive the check names")
		}
	}
	return nil
}

// consistentClock holds the clock part to the shapes PublishWithClock writes: a closed set of modes, a short printable name, a lock exactly when the
// state is the lock.
func (p Published) consistentClock() error {
	c := p.Clock
	if c == nil {
		if p.State == StateClockLocked {
			return errors.New("a clock lock without the clock")
		}
		return nil
	}
	switch {
	case c.Mode != ClockOK && c.Mode != ClockRollback && c.Mode != ClockLocked:
		return errors.New("not a clock mode")
	case c.NoLock && p.State == StateClockLocked:
		return errors.New("a clock that decides no licensed feature is a lock")
	case c.NoLock && (p.State == StateBuildGrace || ((p.State == StateActive || p.State == StateGrace) && !p.Expires.IsZero())):
		return errors.New("no_lock for a license that the clock decides")
	case !c.NoLock && (c.Mode == ClockLocked) != (p.State == StateClockLocked):
		return errors.New("the clock lock and the license state disagree")
	case c.GraceUsedSeconds < 0 || c.GraceUsedSeconds > 1<<40:
		return errors.New("a grace used by a wrong amount")
	case c.BehindSeconds < 0 || (c.Mode == ClockOK && c.BehindSeconds != 0):
		return errors.New("a clock that is behind by a wrong amount")
	case len(c.AckedBy) > maxAckedBy || printableName(c.AckedBy) != c.AckedBy:
		return errors.New("a name that is not a short printable one")
	}
	return nil
}
