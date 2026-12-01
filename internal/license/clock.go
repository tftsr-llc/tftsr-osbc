// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The clock-rollback defence. A time-limited license is only as good as the clock it is judged by, so the host keeps the highest time it has
// seen (the high-water mark) in a file only root can write and that carries a MAC. A clock that is found more than ClockTolerance behind the
// mark, while the kernel does not say it is synchronised with a time source, is a rollback: the host goes on (a wrong clock must never take a
// 911 system down) and says so loudly, and if nobody has put it right after ClockGrace of real time the licensed features fall back to the free
// tier. The grace is counted in real time as the kernel measures it (the uptime of one boot; across a reboot at least the new boot's uptime, and,
// while a rollback lasts, the clock moving forward, so a host that was switched off does not stop it), not in clock time, so moving the clock again does not stop it. What was
// used stays used until a synchronised look or an acknowledgement forgives it: a clock that is right for one look and wrong again is not a new start.
//
// A synchronised clock is trusted: it can only be set by root, and an install does not give anybody root. When the kernel says the clock is
// synchronised and it is behind the mark, the mark was wrong (the clock had been ahead), and the mark is brought back to the clock.

const (
	// ClockTolerance is how far behind the high-water mark the clock may be without being called a rollback (a step by NTP, a leap second, a
	// daylight-saving mistake on a host that keeps local time).
	ClockTolerance = 24 * time.Hour
	// ClockGrace is how long a rollback is tolerated, in time the host was running, before the free tier applies.
	ClockGrace = 30 * 24 * time.Hour

	clockStateFile = "clock.state"
	clockKeyFile   = "clock.key"
	clockVersion   = 1
	maxClockFile   = 4096
	maxAckedBy     = 64
)

// ErrNoRollback is the answer to an acknowledgement when there is no rollback, or tamper, to acknowledge.
var ErrNoRollback = errors.New("license: the clock is fine: there is nothing to acknowledge")

// ClockMode is what the guard says about the clock.
type ClockMode string

// The modes. A rollback keeps every licensed feature and raises the alarm; a lock is the end of the grace: the free tier.
const (
	ClockOK       ClockMode = "ok"
	ClockRollback ClockMode = "rollback"
	ClockLocked   ClockMode = "locked"
)

// ClockReport is what Observe, Check and Ack say.
type ClockReport struct {
	Mode      ClockMode
	HighWater time.Time     // the highest time seen
	Behind    time.Duration // how far the clock is behind the mark (zero unless a rollback)
	Since     time.Time     // when the rollback was found (zero unless a rollback or a lock)
	GraceEnds time.Time     // when the grace ends, counted from now (zero unless a rollback)
	// Tampered says the guard's own state was missing, damaged or not its own: it is treated as a rollback.
	Tampered bool
	// Corrected says this look found the mark ahead of a synchronised clock, or a clock that had caught up, and put the mark right; Moved is how far
	// the mark was moved back in the first case (zero otherwise).
	Corrected bool
	Moved     time.Duration
	// Exempt says the clock decides no licensed feature on this host (a perpetual license, or nothing licensed to take; see ClockFor): whatever the guard finds, nothing is switched off. The guard does not set it;
	// the caller who knows the license does.
	Exempt bool
	// Used is how much of the grace was used by rollbacks that are over (or, in a rollback, so far), and stays used until a synchronised look or an
	// acknowledgement forgives it.
	Used    time.Duration
	AckedAt time.Time // the last acknowledgement (zero if none)
	AckedBy string
}

// ClockGuard keeps the high-water mark in Dir (clock.key and clock.state; the directory must be one of root that others cannot write).
type ClockGuard struct {
	Dir string
	// Tolerance and Grace are ClockTolerance and ClockGrace when zero.
	Tolerance, Grace time.Duration
	// Synced says whether the kernel's clock is synchronised with a time source; nil means it is not known (not synchronised).
	Synced func() bool
	// Uptime gives the id of this boot and the time the host has been up (nil: DefaultUptime). If it fails, the clock moving forward is the only
	// measure of elapsed time there is.
	Uptime func() (bootID string, up time.Duration, err error)
}

func (g *ClockGuard) tolerance() time.Duration {
	if g.Tolerance > 0 {
		return g.Tolerance
	}
	return ClockTolerance
}

func (g *ClockGuard) grace() time.Duration {
	if g.Grace > 0 {
		return g.Grace
	}
	return ClockGrace
}

// clockBody is what is kept and what the MAC covers.
type clockBody struct {
	V         int       `json:"v"`
	HighWater time.Time `json:"high_water"`
	Seen      time.Time `json:"seen"`
	BootID    string    `json:"boot_id"`
	Uptime    int64     `json:"uptime_ns"`
	Rollback  bool      `json:"rollback"`
	Since     time.Time `json:"since,omitzero"`
	Used      int64     `json:"used_ns"`
	Tampered  bool      `json:"tampered"`
	AckedAt   time.Time `json:"acked_at,omitzero"`
	AckedBy   string    `json:"acked_by,omitempty"`
	Acks      int       `json:"acks"`
}

type clockFile struct {
	clockBody
	MAC string `json:"mac"`
}

func (g *ClockGuard) checkDir() error {
	di, err := os.Lstat(g.Dir)
	if err != nil {
		return err
	}
	if !di.IsDir() || !trustedOwner(di) || di.Mode().Perm()&0o022 != 0 {
		return errors.New("license: the clock state directory must be a real directory of root that others cannot write")
	}
	return nil
}

// loadKey reads the key. When there is none, or it is not a key, a new one is made if create is set (a state made under the old key then fails its
// MAC, which is what a replaced key should do). missing says there was no key; damaged says there was one and it was no good.
func (g *ClockGuard) loadKey(create bool) (key []byte, missing, damaged bool, err error) {
	b, rerr := readTrusted(filepath.Join(g.Dir, clockKeyFile), 256)
	if rerr == nil && len(b) == 32 {
		return b, false, false, nil
	}
	missing = errors.Is(rerr, os.ErrNotExist)
	damaged = !missing
	if !create {
		return nil, missing, damaged, nil
	}
	key = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, false, false, err
	}
	if err := writeAtomic(filepath.Join(g.Dir, clockKeyFile), key); err != nil {
		return nil, false, false, err
	}
	return key, missing, damaged, nil
}

func mac(key []byte, body clockBody) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, key)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// loadState reads and verifies the state; ok false means it is missing or not its own.
func (g *ClockGuard) loadState(key []byte) (clockBody, bool) {
	b, err := readTrusted(filepath.Join(g.Dir, clockStateFile), maxClockFile)
	if err != nil || key == nil {
		return clockBody{}, false
	}
	var f clockFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&f) != nil {
		return clockBody{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return clockBody{}, false
	}
	want, err := mac(key, f.clockBody)
	if err != nil || !hmac.Equal([]byte(want), []byte(f.MAC)) || f.V != clockVersion {
		return clockBody{}, false
	}
	return f.clockBody, true
}

func (g *ClockGuard) save(key []byte, st clockBody) error {
	m, err := mac(key, st)
	if err != nil {
		return err
	}
	b, err := json.Marshal(clockFile{clockBody: st, MAC: m})
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(g.Dir, clockStateFile), append(b, '\n'))
}

// writeAtomic writes data to path (0600) through a temporary file in the same directory.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".clock-*")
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
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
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
	// the rename itself must reach the disk too: a power cut after a first install must not keep the key and lose the state, which would read as a tamper
	if d, err := os.Open(filepath.Dir(path)); err == nil { //nolint:gosec // the guard's own directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// lock takes the guard's lock (a file in its directory): two looks at once (the service's run and one by hand) must not lose what the other wrote.
func (g *ClockGuard) lock() (unlock func(), err error) {
	if err := g.checkDir(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(g.Dir, "clock.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the guard's own directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { //nolint:gosec // a file descriptor of this process
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (g *ClockGuard) uptime() (string, time.Duration, error) {
	if g.Uptime != nil {
		return g.Uptime()
	}
	return DefaultUptime()
}

// load gives the state to work from: the one on disk, a fresh one on a new install (no key and no state), or a tampered one (a rollback that
// starts now: the state is missing, damaged or not made with this key).
func (g *ClockGuard) load(now time.Time, create bool) (key []byte, st clockBody, tampered bool, err error) {
	if err := g.checkDir(); err != nil {
		return nil, clockBody{}, false, err
	}
	key, keyMissing, keyDamaged, err := g.loadKey(create)
	if err != nil {
		return nil, clockBody{}, false, err
	}
	stateMissing := statMissing(filepath.Join(g.Dir, clockStateFile))
	if st, ok := g.loadState(key); ok && !keyDamaged {
		return key, st, false, nil
	}
	if keyMissing && stateMissing {
		return key, g.newState(now, false), false, nil
	}
	return key, g.newState(now, true), true, nil
}

// newState is the state of a new install, or the one a tamper starts (a rollback that starts now). It starts at this boot, so that the time before it
// is not counted.
func (g *ClockGuard) newState(now time.Time, tampered bool) clockBody {
	st := clockBody{V: clockVersion, HighWater: now, Seen: now}
	if tampered {
		st.Rollback, st.Since, st.Tampered = true, now, true
	}
	if id, up, err := g.uptime(); err == nil && id != "" {
		st.BootID, st.Uptime = id, int64(up)
	}
	return st
}

func statMissing(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// Observe looks at the clock at now, updates and keeps the state, and says where the clock stands. It is for the one process that keeps the state
// (the license publisher, which runs every five minutes).
func (g *ClockGuard) Observe(now time.Time) (ClockReport, error) {
	unlock, err := g.lock()
	if err != nil {
		return ClockReport{}, err
	}
	defer unlock()
	key, st, tampered, err := g.load(now, true)
	if err != nil {
		return ClockReport{}, err
	}
	bootID, up, uerr := g.uptime()
	// the time that has really gone by since the last look. real is what the kernel measures (the uptime of one boot, which the clock cannot move; after
	// a reboot the uptime of the new boot); full also counts, after a reboot, the clock moving forward (a host that was off), and, where there is no
	// uptime, is all there is. A look that ends a rollback or starts one counts real only: a clock put right across a reboot is not a time that went by.
	// measured: there is a boot id now and a stored one to measure from. An empty stored id (the uptime could not be read at the last look, or at the first)
	// is nothing to measure from, not a new boot: the host that was being followed did not just start.
	measured := uerr == nil && bootID != "" && st.BootID != ""
	var real, full time.Duration
	switch {
	case measured && bootID == st.BootID:
		real = up - time.Duration(st.Uptime)
		full = real
	case measured:
		real = up
		full = real
		if f := now.Sub(st.Seen); f > full {
			full = f
		}
	default:
		real = now.Sub(st.Seen)
		full = real
	}
	if real < 0 {
		real = 0
	}
	if full < 0 {
		full = 0
	}
	// the mark is a lower bound on the true time: it advances with the time the kernel measures, so a clock that is held back in small steps (never more
	// than the tolerance behind the highest value it showed) falls behind it and is found. Without an uptime there is nothing to measure it by.
	if measured {
		st.HighWater = st.HighWater.Add(real)
	}
	wasRollback := st.Rollback && !tampered // the grace was already running before this look
	behind := st.HighWater.Sub(now)
	synced := g.Synced != nil && g.Synced()
	corrected, forgiven, moved := false, false, time.Duration(0)
	forgive := func() { // the clock is trusted: nothing it did before counts any more
		st.Rollback, st.Since, st.Used, st.Tampered = false, time.Time{}, 0, false
		corrected, forgiven = true, true
	}
	switch {
	case synced && (st.Tampered || st.Rollback || behind > g.tolerance()):
		// the clock is trusted: if it is behind the mark, the mark was ahead of the true time
		if behind > 0 {
			moved = behind
			st.HighWater = now
		}
		forgive()
	case tampered:
		// a rollback that starts now (load made it)
	case st.Rollback && !st.Tampered && !now.Before(st.HighWater):
		// the clock has caught up with the mark: the notice ends, but what was used stays used (the next rollback goes on from it)
		st.Rollback, st.Since = false, time.Time{}
		corrected = true
	case synced:
		st.Used, forgiven = 0, true // a synchronised clock forgives a grace that was used before
		if behind > 0 {
			st.HighWater = now // and the mark follows it down (a small step back is not a deficit that builds up)
		}
	case behind > g.tolerance() && !st.Rollback:
		st.Rollback, st.Since = true, now // the grace goes on from what was used before
	}
	if !forgiven && !tampered && (wasRollback || st.Rollback) {
		d := real
		if wasRollback && st.Rollback {
			d = full
		}
		if d > g.grace() {
			d = g.grace() // no more than the whole grace counts for one look (and nothing wraps around)
		}
		st.Used = min(st.Used+int64(d), int64(g.grace())) // never more than the grace: it cannot wrap around, whatever the clock and the reboots do
	}
	if now.After(st.HighWater) {
		st.HighWater = now
	}
	st.Seen, st.BootID, st.Uptime = now, bootID, int64(up)
	if uerr != nil {
		st.BootID, st.Uptime = "", 0
	}
	if err := g.save(key, st); err != nil {
		return ClockReport{}, err
	}
	out := g.report(st, now)
	out.Corrected, out.Moved = corrected, moved
	return out, nil
}

func (g *ClockGuard) report(st clockBody, now time.Time) ClockReport {
	r := ClockReport{Mode: ClockOK, HighWater: st.HighWater, Tampered: st.Tampered, AckedAt: st.AckedAt, AckedBy: st.AckedBy}
	if used := time.Duration(st.Used); used > 0 {
		r.Used = used
	}
	if !st.Rollback {
		return r
	}
	r.Since = st.Since
	if b := st.HighWater.Sub(now); b > 0 {
		r.Behind = b
	}
	left := g.grace() - time.Duration(st.Used)
	if left <= 0 {
		r.Mode = ClockLocked
		return r
	}
	r.Mode = ClockRollback
	r.GraceEnds = now.Add(left)
	return r
}

// Check says where the clock stands from the state on disk, without writing anything (for a helper that must honour a lock but is not the
// keeper of the state). No state at all is a clock that is fine; a state that is damaged, or a directory that is not safe, is not believed.
func (g *ClockGuard) Check(now time.Time) ClockReport {
	_, st, _, err := g.load(now, false)
	if errors.Is(err, os.ErrNotExist) {
		return ClockReport{Mode: ClockOK, HighWater: now} // no guard has ever run here (the directory is not there): nothing to honour
	}
	if err != nil {
		return ClockReport{Mode: ClockRollback, Tampered: true, HighWater: now}
	}
	// a synchronised clock is trusted: the next look forgives what is stored, and until then it is not held against the host
	if g.Synced != nil && (st.Rollback || st.Tampered) && g.Synced() {
		return ClockReport{Mode: ClockOK, HighWater: now}
	}
	// a rollback made since the last look: the mark as of now (it has advanced with the kernel's time) against a clock that is not synchronised
	if !st.Rollback {
		if id, up, uerr := g.uptime(); uerr == nil && id != "" && st.BootID != "" {
			real := up
			if id == st.BootID {
				real = up - time.Duration(st.Uptime)
			}
			if real > 0 {
				st.HighWater = st.HighWater.Add(real)
			}
			if st.HighWater.Sub(now) > g.tolerance() && (g.Synced == nil || !g.Synced()) {
				st.Rollback, st.Since = true, now
			}
		}
	}
	return g.report(st, now)
}

// Ack puts the mark at now and ends a rollback, a lock, a tamper or a grace that was used: the operator says the clock is right. It records who. It is refused (ErrNoRollback)
// when there is nothing to acknowledge, so it cannot be used to move the mark back at will.
func (g *ClockGuard) Ack(now time.Time, by string) (ClockReport, error) {
	unlock, err := g.lock()
	if err != nil {
		return ClockReport{}, err
	}
	defer unlock()
	key, st, tampered, err := g.load(now, true)
	if err != nil {
		return ClockReport{}, err
	}
	if !st.Rollback && !tampered && st.Used == 0 {
		return ClockReport{}, ErrNoRollback
	}
	st.HighWater, st.Seen = now, now
	st.Rollback, st.Since, st.Used, st.Tampered = false, time.Time{}, 0, false
	st.AckedAt, st.AckedBy = now, printableName(by)
	st.Acks++
	st.BootID, st.Uptime = "", 0 // what the next look measures from is the boot as it is seen then, if it can be seen
	if bootID, up, uerr := g.uptime(); uerr == nil && bootID != "" {
		st.BootID, st.Uptime = bootID, int64(up)
	}
	if err := g.save(key, st); err != nil {
		return ClockReport{}, err
	}
	return g.report(st, now), nil
}

// printableName keeps the printable ASCII of s, at most maxAckedBy of it: the name of whoever acknowledged goes to terminals and the status.
func printableName(s string) string {
	out := make([]byte, 0, maxAckedBy)
	for i := 0; i < len(s) && len(out) < maxAckedBy; i++ {
		if c := s[i]; c >= 0x20 && c <= 0x7e {
			out = append(out, c)
		}
	}
	return string(out)
}
