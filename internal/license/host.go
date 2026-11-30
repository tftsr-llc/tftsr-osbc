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
// file changes and every hour.
const PublishMaxAge = 2 * time.Hour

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
	p := PublishedOf(st, now)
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
	case StateFree, StateActive, StateGrace, StateExpired, StateSupportEnded, StateBuildGrace, StateBuildNotCovered:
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
	case !p.UpdatesUntil.IsZero() && p.State != StateActive && p.State != StateSupportEnded && p.State != StateBuildGrace && p.State != StateBuildNotCovered:
		return errors.New("an end of updates in a state that has none")
	}
	return nil
}
