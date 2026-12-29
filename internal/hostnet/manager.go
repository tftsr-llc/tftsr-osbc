// SPDX-License-Identifier: AGPL-3.0-only

package hostnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Manager applies the model of the interfaces to the host's NetworkManager, with a way back.
//
// What it owns is what its record says it made (the keyfile and the UUID of each link), never what a name suggests: a keyfile of an administrator
// called osbc-x is never taken for ours. Before anything changes it writes a pending marker (the previous files, the previous record and the links
// it is about to make) and arms a timer outside this process that reverts; the confirmation removes the marker and stops the timer; at boot a
// marker that is still there is a revert, whatever the clock says. The apply, the confirmation and the revert are separate processes (the helper, the
// timer's unit, the boot unit), so every one of them holds a lock on the state directory for as long as it works.
type Manager struct {
	Dir      string // the keyfile directory (Dir)
	StateDir string // record.json, pending.json and the lock, root only
	// Window is how long the change stands without a confirmation.
	Window time.Duration
	// RevertCommand is what the timer runs (the helper's hostnet-revert).
	RevertCommand []string
	// Run runs one command (an argument list, no shell).
	Run func(ctx context.Context, argv []string) error
	// Lookup gives the hardware address of a NIC of this host, or an error when there is none of that name: every ethernet link of the model must be a
	// NIC the host has, and with the address the model pins. Nil does not check (the unit tests).
	Lookup func(name string) (string, error)
	// FilesOnly makes a revert put the files and the record back and run nothing: for the boot unit, which runs before NetworkManager reads them.
	FilesOnly bool

	mu sync.Mutex
}

// Pending is a change that waits for its confirmation.
type Pending struct {
	// Tag names the change (the digest of the configuration it belongs to): a confirmation must carry it, so that a stale or replayed one confirms
	// nothing.
	Tag      string    `json:"tag"`
	Deadline time.Time `json:"deadline"`
}

type owned struct {
	File string `json:"file"`
	UUID string `json:"uuid"`
	Kind string `json:"kind"`
	// Addr is true for a link that has addresses: one that cannot come up fails a change, while a bond's member or a VLAN's parent without carrier does not.
	Addr bool `json:"addr,omitempty"`
}

type record struct {
	Generation uint64 `json:"generation"`
	// Tag is the tag of the last change that was applied and not reverted: a confirmation of any other tag is of a change the host does not have.
	Tag   string           `json:"tag,omitempty"`
	Links map[string]owned `json:"links"`
}

type marker struct {
	Pending
	PreviousFiles  map[string]string `json:"previous_files"`
	PreviousRecord record            `json:"previous_record"`
	// Created are the links this change makes: a revert removes their keyfiles whatever the record says (it may not have been written).
	Created []string `json:"created,omitempty"`
}

const (
	revertUnit  = "osbc-hostnet-revert"
	retryUnit   = "osbc-hostnet-revert-retry"
	recordFile  = "record.json"
	pendingFile = "pending.json"
	lockFile    = "lock"
)

var (
	fileRe = regexp.MustCompile(`^osbc-([a-z][a-z0-9_.-]{0,14})\.nmconnection$`)
	kinds  = map[string]int{config.KindBond: 0, config.KindEthernet: 1, config.KindVLAN: 2}
)

func (m *Manager) run(ctx context.Context, argv ...string) error {
	if m.FilesOnly {
		return nil
	}
	return m.Run(ctx, argv)
}

// lock takes the lock of the state directory, against the other processes that change the network, and the one of this process.
func (m *Manager) lock() (func(), error) {
	m.mu.Lock()
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("hostnet: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(m.StateDir, lockFile), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the state directory of this program
	if err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("hostnet: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { //nolint:gosec // a file descriptor of this process
		_ = f.Close()
		m.mu.Unlock()
		return nil, fmt.Errorf("hostnet: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // see above
		_ = f.Close()
		m.mu.Unlock()
	}, nil
}

func validRecord(r record) error {
	for name, o := range r.Links {
		if !nameRe.MatchString(name) || o.File != FileName(name) || o.UUID != UUID(name) {
			return errors.New("an entry is not ours")
		}
		if _, ok := kinds[o.Kind]; !ok {
			return errors.New("an entry has no kind")
		}
	}
	return nil
}

func (m *Manager) readRecord() (record, error) {
	b, err := os.ReadFile(filepath.Join(m.StateDir, recordFile)) //nolint:gosec // the state directory of this program
	if errors.Is(err, os.ErrNotExist) {
		return record{Links: map[string]owned{}}, nil
	}
	if err != nil {
		return record{}, fmt.Errorf("hostnet: the record of what the SBC made cannot be read: %w", err)
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil || r.Links == nil || validRecord(r) != nil {
		return record{}, errors.New("hostnet: the record of what the SBC made is damaged: it is never rebuilt by matching names; the operator must adopt the connections explicitly")
	}
	return r, nil
}

// Pending returns the change that waits for its confirmation, if there is one.
func (m *Manager) Pending() (Pending, bool, error) {
	mk, ok, err := m.readMarker()
	return mk.Pending, ok, err
}

// readMarker reads the pending marker. A damaged one is moved aside (kept for the operator) and reported, so that it blocks one change and not every
// change after it.
func (m *Manager) readMarker() (marker, bool, error) {
	path := filepath.Join(m.StateDir, pendingFile)
	b, err := os.ReadFile(path) //nolint:gosec // the state directory of this program
	if errors.Is(err, os.ErrNotExist) {
		return marker{}, false, nil
	}
	if err != nil {
		return marker{}, false, fmt.Errorf("hostnet: %w", err)
	}
	var mk marker
	if err := json.Unmarshal(b, &mk); err != nil {
		aside := path + ".damaged-" + time.Now().UTC().Format("20060102T150405")
		if rerr := os.Rename(path, aside); rerr != nil {
			return marker{}, false, fmt.Errorf("hostnet: the pending marker is damaged and could not be moved aside: %w", rerr)
		}
		return marker{}, false, fmt.Errorf("hostnet: the pending marker was damaged: it is kept as %s; check the network with show links and show addresses in the console of the SBC", aside)
	}
	return mk, true, nil
}

// writeAtomic writes a file of the given mode so that it is there whole or not at all: a temporary file in the directory, synced, renamed.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".osbc-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil { //nolint:gosec // a directory of this program
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (m *Manager) writeJSON(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(m.StateDir, name), b, 0o600)
}

// deleteConn removes a connection by its UUID. One NetworkManager no longer has is not an error: reloading after a keyfile was removed already
// dropped it, and that is the state asked for. It is recognised by nmcli's exit status (10), not by its wording, which is in the host's language.
func (m *Manager) deleteConn(ctx context.Context, uuid string) error {
	err := m.run(ctx, "nmcli", "connection", "delete", "uuid", uuid)
	if err == nil {
		return nil
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == 10 {
		return nil
	}
	if strings.Contains(err.Error(), "unknown connection") {
		return nil
	}
	return err
}

// armArgs is the command that arms a timer which reverts the change with this tag: the tag keeps a timer that fires late from reverting a later change.
func (m *Manager) armArgs(unit string, after time.Duration, tag string) []string {
	args := []string{"systemd-run", fmt.Sprintf("--on-active=%ds", int(after.Seconds())), "--unit=" + unit, "--collect",
		// the revert runs with what it needs: the two directories it writes, and D-Bus (a unix socket) to NetworkManager and systemd
		"-p", "ProtectSystem=strict", "-p", "NoNewPrivileges=yes", "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes",
		"-p", "CapabilityBoundingSet=", "-p", "RestrictAddressFamilies=AF_UNIX",
		"-p", "ReadWritePaths=" + m.Dir + " " + m.StateDir}
	args = append(args, m.RevertCommand...)
	return append(args, "-tag", tag)
}

// stopTimers stops the timers of an earlier change: a timer that elapsed stays loaded and would make the next arming fail, and a retry armed for an
// earlier change must not be left to fire.
func (m *Manager) stopTimers(ctx context.Context) {
	_ = m.run(ctx, "systemctl", "stop", revertUnit+".timer")
	_ = m.run(ctx, "systemctl", "stop", retryUnit+"*.timer")
}

// ArmRetry arms another timer for the change with this tag, for a revert that failed and left the marker (the timer is a one-shot). Each retry is a
// unit of its own: the one that failed is still running when it arms the next.
func (m *Manager) ArmRetry(ctx context.Context, after time.Duration, tag string) error {
	return m.run(ctx, m.armArgs(fmt.Sprintf("%s-%d", retryUnit, time.Now().Unix()), after, tag)...)
}

// order lists link names by what they depend on: bonds, then NICs, then VLANs.
func order(links map[string]owned) []string {
	names := make([]string, 0, len(links))
	for n := range links {
		names = append(names, n)
	}
	sort.Strings(names)
	sort.SliceStable(names, func(i, j int) bool { return kinds[links[names[i]].Kind] < kinds[links[names[j]].Kind] })
	return names
}

func hasAddr(l config.Interface) bool { return len(l.Addresses) > 0 }

// WouldChange says whether Apply would change the host's network. It changes nothing itself. A change that waits for its confirmation is one that Apply undoes first.
func (m *Manager) WouldChange(links []config.Interface) (bool, error) {
	unlock, err := m.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	if _, waiting, err := m.readMarker(); err != nil || waiting {
		return waiting, err
	}
	if len(links) == 0 {
		return false, nil
	}
	want, err := Keyfiles(links)
	if err != nil {
		return false, err
	}
	rec, err := m.readRecord()
	if err != nil {
		return false, err
	}
	for _, l := range links {
		cur, err := os.ReadFile(filepath.Join(m.Dir, FileName(l.Name))) //nolint:gosec // the keyfile directory
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, fmt.Errorf("hostnet: %w", err)
		}
		if string(cur) != want[FileName(l.Name)] {
			return true, nil
		}
	}
	for name := range rec.Links {
		if !slices.ContainsFunc(links, func(l config.Interface) bool { return l.Name == name }) {
			return true, nil
		}
	}
	return false, nil
}

// Apply makes the host's network the model, or leaves it as it was and says why. A change that waits for its confirmation is undone first: this
// apply goes on from what was confirmed (it is what the revert of a commit that nobody confirmed does, and that may be a configuration with no
// interfaces). An empty model then leaves the host alone. A change that leaves everything as it is does nothing and returns no tag. Otherwise it
// returns the pending change: confirm it with Confirm, or the timer reverts it.
func (m *Manager) Apply(ctx context.Context, links []config.Interface, tag string) (Pending, error) {
	unlock, err := m.lock()
	if err != nil {
		return Pending{}, err
	}
	defer unlock()
	old, waiting, err := m.readMarker()
	if err != nil {
		return Pending{}, err
	}
	if waiting {
		// with a context of its own: the time of this apply is for the change, not for what it has to undo first
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
		err := m.revert(rctx, old)
		cancel()
		if err != nil {
			return Pending{}, err
		}
	}
	if len(links) == 0 {
		return Pending{}, nil
	}
	if tag == "" || len(tag) > 128 {
		return Pending{}, errors.New("hostnet: a change needs a tag (the digest of its configuration)")
	}
	want, err := Keyfiles(links)
	if err != nil {
		return Pending{}, err
	}
	rec, err := m.readRecord()
	if err != nil {
		return Pending{}, err
	}
	next := record{Generation: rec.Generation + 1, Tag: tag, Links: map[string]owned{}}
	prevFiles := map[string]string{}
	var changed, removed, created []string // link names
	for _, l := range links {
		file := FileName(l.Name)
		path := filepath.Join(m.Dir, file)
		cur, err := os.ReadFile(path) //nolint:gosec // the keyfile directory
		switch {
		case err == nil:
			if o, mine := rec.Links[l.Name]; !mine || o.UUID != UUID(l.Name) {
				return Pending{}, fmt.Errorf("hostnet: %s exists and is not one the SBC made: it is not overwritten", path)
			}
			if string(cur) != want[file] {
				prevFiles[file] = string(cur)
				changed = append(changed, l.Name)
			}
		case errors.Is(err, os.ErrNotExist):
			changed = append(changed, l.Name)
			created = append(created, l.Name)
		default:
			return Pending{}, fmt.Errorf("hostnet: %w", err)
		}
		next.Links[l.Name] = owned{File: file, UUID: UUID(l.Name), Kind: l.Kind, Addr: hasAddr(l)}
	}
	inModel := map[string]bool{}
	for _, l := range links {
		inModel[l.Name] = true
	}
	for name, o := range rec.Links {
		if inModel[name] {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(m.Dir, o.File)); err == nil { //nolint:gosec // the keyfile directory
			prevFiles[o.File] = string(b)
		}
		removed = append(removed, name)
	}
	sort.Strings(removed)
	// the NICs are checked for the links that change: a model the host already has is not refused for a NIC that went away since (what a revert applies)
	if err := m.checkNICs(links, changed); err != nil {
		return Pending{}, err
	}
	if len(changed) == 0 && len(removed) == 0 {
		if rec.Tag != tag { // the host has this network: the confirmation of this tag is of what stands
			if err := m.writeJSON(recordFile, next); err != nil {
				return Pending{}, fmt.Errorf("hostnet: the record: %w", err)
			}
		}
		return Pending{}, nil
	}
	mk := marker{Pending: Pending{Tag: tag, Deadline: time.Now().Add(m.Window)}, PreviousFiles: prevFiles, PreviousRecord: rec, Created: created}
	if err := m.writeJSON(pendingFile, mk); err != nil {
		return Pending{}, fmt.Errorf("hostnet: the pending marker: %w", err)
	}
	// the timer first: if it cannot be armed nothing has changed and there is no way back to rely on. A timer that elapsed and stays loaded would make
	// the next arming fail, so it is stopped first.
	m.stopTimers(ctx)
	if err := m.run(ctx, m.armArgs(revertUnit, m.Window, tag)...); err != nil {
		_ = os.Remove(filepath.Join(m.StateDir, pendingFile))
		return Pending{}, fmt.Errorf("hostnet: the revert timer could not be armed, so nothing was changed: %w", err)
	}
	fail := func(e error) (Pending, error) {
		// with a context of its own: the one of this apply may be the thing that ran out
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
		defer cancel()
		if rerr := m.revert(rctx, mk); rerr != nil {
			return Pending{}, fmt.Errorf("%w; and the change could not be undone: %w", e, rerr)
		}
		return Pending{}, e
	}
	for _, name := range changed {
		if err := writeAtomic(filepath.Join(m.Dir, FileName(name)), []byte(want[FileName(name)]), FileMode); err != nil {
			return fail(fmt.Errorf("hostnet: %w", err))
		}
	}
	for _, name := range removed {
		if err := os.Remove(filepath.Join(m.Dir, rec.Links[name].File)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(fmt.Errorf("hostnet: %w", err))
		}
	}
	if err := m.writeJSON(recordFile, next); err != nil {
		return fail(fmt.Errorf("hostnet: the record: %w", err))
	}
	if err := m.run(ctx, "nmcli", "connection", "reload"); err != nil {
		return fail(err)
	}
	for _, name := range removed {
		if err := m.deleteConn(ctx, rec.Links[name].UUID); err != nil {
			return fail(err)
		}
	}
	isChanged := map[string]bool{}
	for _, n := range changed {
		isChanged[n] = true
	}
	for _, name := range order(next.Links) {
		if !isChanged[name] {
			continue
		}
		if err := m.run(ctx, "nmcli", "connection", "up", "uuid", UUID(name)); err != nil && (next.Links[name].Addr || !deviceUnavailable(err)) {
			// a NIC with no carrier (a bond's member, the parent of a VLAN) does not come up by itself and need not: the link that carries its
			// addresses does, and that one failing is a change that did not take. Any other failure of a link is one too.
			return fail(err)
		}
	}
	return mk.Pending, nil
}

// checkNICs refuses a model that names an ethernet NIC the host does not have, or one whose hardware address is not the one the model pins: nothing is
// changed for it. (A VLAN and a bond are made by NetworkManager.)
func (m *Manager) checkNICs(links []config.Interface, changed []string) error {
	if m.Lookup == nil {
		return nil
	}
	isChanged := map[string]bool{}
	for _, n := range changed {
		isChanged[n] = true
	}
	for _, l := range links {
		if l.Kind != config.KindEthernet || !isChanged[l.Name] {
			continue
		}
		mac, err := m.Lookup(l.Name)
		if err != nil {
			return fmt.Errorf("hostnet: the NIC %q of the interfaces is not on this host: %w", l.Name, err)
		}
		if l.MAC != "" && !strings.EqualFold(mac, l.MAC) {
			return fmt.Errorf("hostnet: the NIC %q has the hardware address %s, not the %s of the interfaces", l.Name, mac, l.MAC)
		}
	}
	return nil
}

// deviceUnavailable says whether nmcli refused to activate a profile because there is no device that can take it now (no carrier, not there): the
// only failure of a link without an address that a change goes on from. nmcli runs with LC_ALL=C, so the words are the same everywhere.
func deviceUnavailable(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "No suitable device") || strings.Contains(msg, "not available")
}

// Confirm accepts the change with that tag: the marker goes and the timer is stopped. Another tag, a change the host has already reverted, or one it
// never made confirms nothing: the answer is an error, and the commit that asked goes back by itself.
func (m *Manager) Confirm(ctx context.Context, tag string) error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	mk, ok, err := m.readMarker()
	if err != nil {
		return err
	}
	if !ok {
		rec, err := m.readRecord()
		if err != nil {
			return err
		}
		if rec.Tag == tag {
			return nil // confirmed before, or a configuration that left the network as it was
		}
		return errors.New("hostnet: the network of that configuration is not the one the host has (the change was reverted, or never made)")
	}
	if mk.Tag != tag {
		return errors.New("hostnet: the change of the network that waits for its confirmation is another one (it is not this tag's)")
	}
	if err := os.Remove(filepath.Join(m.StateDir, pendingFile)); err != nil {
		return fmt.Errorf("hostnet: %w", err)
	}
	// a timer that is not there any more is fine: a revert with no marker does nothing
	m.stopTimers(ctx)
	return nil
}

// Revert undoes the change that waits for its confirmation, if there is one (the timer and the boot unit run it). With nothing pending it does nothing.
func (m *Manager) Revert(ctx context.Context) error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	mk, ok, err := m.readMarker()
	if err != nil || !ok {
		return err
	}
	return m.revert(ctx, mk)
}

// RevertIf is Revert for the change with this tag only: the timer was armed for it, and a later change that waits has a timer of its own.
func (m *Manager) RevertIf(ctx context.Context, tag string) error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	mk, ok, err := m.readMarker()
	if err != nil || !ok || mk.Tag != tag {
		return err
	}
	return m.revert(ctx, mk)
}

// revert puts back what the marker says and removes what the change made. The caller holds the lock.
func (m *Manager) revert(ctx context.Context, mk marker) error {
	prev := mk.PreviousRecord
	if prev.Links == nil {
		prev.Links = map[string]owned{}
	}
	// the marker is read from disk and is used to write files as root: it is checked like the record
	if err := validRecord(prev); err != nil {
		return fmt.Errorf("hostnet: the pending marker is not ours (%w): nothing was changed", err)
	}
	files := make([]string, 0, len(mk.PreviousFiles))
	for f := range mk.PreviousFiles {
		sub := fileRe.FindStringSubmatch(f)
		if sub == nil {
			return fmt.Errorf("hostnet: the marker names %q, which is not a keyfile of ours: nothing was changed", f)
		}
		if _, ok := prev.Links[sub[1]]; !ok {
			return fmt.Errorf("hostnet: the marker restores %q, a link the record did not have: nothing was changed", f)
		}
		files = append(files, f)
	}
	for _, n := range mk.Created {
		if !nameRe.MatchString(n) {
			return errors.New("hostnet: the marker names a link that is not ours: nothing was changed")
		}
	}
	sort.Strings(files)
	var errs []error
	for _, file := range files {
		if err := writeAtomic(filepath.Join(m.Dir, file), []byte(mk.PreviousFiles[file]), FileMode); err != nil {
			errs = append(errs, err)
		}
	}
	// what the change made goes, whatever the record says: the change may have died before the record was written
	var gone []string
	for _, n := range mk.Created {
		// whatever the record had: the file was not there before this change, so it goes (an administrator may have deleted the profile of a link
		// the record still names)
		if err := os.Remove(filepath.Join(m.Dir, FileName(n))); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		gone = append(gone, UUID(n))
	}
	sort.Strings(gone)
	if len(errs) == 0 { // a record that says the files are gone while one is not would lose track of it
		if err := m.writeJSON(recordFile, prev); err != nil {
			errs = append(errs, err)
		}
	}
	if err := m.run(ctx, "nmcli", "connection", "reload"); err != nil {
		errs = append(errs, err)
	}
	for _, u := range gone {
		if err := m.deleteConn(ctx, u); err != nil {
			errs = append(errs, err)
		}
	}
	restored := map[string]bool{}
	for _, f := range files {
		restored[fileRe.FindStringSubmatch(f)[1]] = true
	}
	for _, name := range order(prev.Links) {
		if !restored[name] {
			continue
		}
		if err := m.run(ctx, "nmcli", "connection", "up", "uuid", UUID(name)); err != nil {
			// the files and the record are back and NetworkManager has read them: that is the revert. A link that does not activate again is told, but it
			// does not keep the marker (every later change would start by trying the same revert, and bring the working links down and up each time)
			fmt.Fprintln(os.Stderr, "hostnet: the link", name, "did not activate again after the revert:", err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("hostnet: the revert did not complete (the marker stays, so the next boot tries again): %w", errors.Join(errs...))
	}
	if err := os.Remove(filepath.Join(m.StateDir, pendingFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("hostnet: %w", err)
	}
	m.stopTimers(ctx)
	return nil
}

// DefaultStateDir is where the record and the pending marker are kept (root only).
const DefaultStateDir = "/var/lib/osbc-hostnet"

// DefaultWindow is longer than the longest commit-confirm of the API (an hour): the change normally ends by that one, confirmed or reverted, and
// this timer is the backstop for when the service that holds it is not there.
const DefaultWindow = 3900 * time.Second

// NewManager is the Manager of a real host: nmcli, systemd-run and systemctl, with the keyfiles under root.
func NewManager(root, stateDir string) *Manager {
	return &Manager{
		Dir:           filepath.Join(root, Dir),
		StateDir:      stateDir,
		Window:        DefaultWindow,
		RevertCommand: []string{"/usr/sbin/osbc-apply", "hostnet-revert", "-root", root, "-state-dir", stateDir},
		Run:           runCommand,
		Lookup: func(name string) (string, error) {
			ifc, err := net.InterfaceByName(name)
			if err != nil {
				return "", err
			}
			return permanentMAC("/sys/class/net", name, ifc.HardwareAddr.String()), nil
		},
	}
}

func runCommand(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return errors.New("hostnet: no command to run")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // fixed program names; the arguments are ours
	cmd.Env = append(os.Environ(), "LC_ALL=C")            // the messages are read by people and by the checks above: one language
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 512 {
			out = out[:512]
		}
		return fmt.Errorf("hostnet: %s: %w: %s", argv[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// permanentMAC is the hardware address a NIC was made with. A member of a bond has the bond's address now (the kernel gives it to every member of an
// 802.3ad or balancing bond), and NetworkManager matches a keyfile's mac-address against the permanent one, so that is what a pinned address is
// compared with. A NIC that is no member has only the one.
func permanentMAC(sysRoot, name, current string) string {
	b, err := os.ReadFile(filepath.Join(sysRoot, name, "bonding_slave", "perm_hwaddr")) //nolint:gosec // sysfs
	if err != nil {
		return current
	}
	if mac := strings.TrimSpace(string(b)); mac != "" {
		return mac
	}
	return current
}
