// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

// SetOwnUUID sets the question what machine this is (its SMBIOS system UUID, which only root can read). It is asked when a person changes ha.fence, with the store
// not locked: it may take seconds. With no answer the fence is not checked, and the result of the commit says so.
func (s *Store) SetOwnUUID(f func() (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ownUUID = f
}

// ownUUIDWait is how long a commit waits for the answer: it holds up the confirmation of another commit, whose time runs.
var ownUUIDWait = 3 * time.Second

// askOwnUUID asks with that limit. An answer that comes later goes nowhere.
func askOwnUUID(ask func() (string, error)) (string, error) {
	type answer struct {
		uuid string
		err  error
	}
	c := make(chan answer, 1)
	go func() {
		u, err := ask()
		c <- answer{u, err}
	}()
	t := time.NewTimer(ownUUIDWait)
	defer t.Stop()
	select {
	case a := <-c:
		if a.err != nil {
			return "", a.err
		}
		return filesweb.ParseSystemUUID(a.uuid)
	case <-t.C:
		return "", errors.New("no answer")
	}
}

// sameMachine says whether two fences are of one type and power off the same machine; what they reach it with (address, user, files) may differ.
func sameMachine(a, b *config.HAFence) bool {
	return a.Method == b.Method && strings.EqualFold(a.SystemUUID, b.SystemUUID) && strings.EqualFold(a.SystemGUID, b.SystemGUID) && a.SystemID == b.SystemID && a.Node == b.Node && a.VMID == b.VMID
}

// fenceReady refuses a commit or a rollback of a person that brings a fence of this very machine. What runs already is not refused, so that a node with such a
// fence can still be changed. unchecked says that there was something to check and this machine did not say what it is. The caller holds commitMu and not s.mu.
func (s *Store) fenceReady(c config.Config) (unchecked bool, err error) {
	s.mu.Lock()
	run, ask := s.run, s.ownUUID
	s.mu.Unlock()
	if c.HA == nil || c.HA.Fence == nil || (run != nil && run.HA != nil && run.HA.Fence != nil && sameMachine(run.HA.Fence, c.HA.Fence)) {
		return false, nil
	}
	if ask == nil {
		return true, nil
	}
	own, err := askOwnUUID(ask)
	if err != nil {
		return true, nil //nolint:nilerr // the commit goes on, and its answer says so
	}
	if err := ownFence(c, own); err != nil {
		return false, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return false, nil
}

// ownFence is the error of a fence that names the machine with the UUID own: the node would power itself off instead of its peer. That a fence names another one is
// no proof that it names the peer (docs/OPERATIONS.md has the test).
func ownFence(c config.Config, own string) error {
	if c.HA == nil || c.HA.Fence == nil {
		return nil
	}
	own, err := filesweb.ParseSystemUUID(own)
	if err != nil {
		return nil //nolint:nilerr // a machine that does not say what it is is not checked
	}
	field, id := "ha.fence.system_uuid", c.HA.Fence.SystemUUID
	if id == "" {
		field, id = "ha.fence.system_guid", c.HA.Fence.SystemGUID
	}
	if id = strings.ToLower(id); id == own || id == turnedUUID(own) {
		return fmt.Errorf("%s is this node itself: the fence must name the machine of the other node, or this node powers itself off when it has to take over. Read the value on the other node (if both show the same one, the two machines have the same UUID: give one of them another)", field)
	}
	return nil
}

// turnedUUID is the same UUID with the bytes of its first three fields the other way round, as some BMCs print it.
func turnedUUID(u string) string {
	turn := func(s string) (out string) {
		for i := len(s); i >= 2; i -= 2 {
			out += s[i-2 : i]
		}
		return out
	}
	return turn(u[:8]) + "-" + turn(u[9:13]) + "-" + turn(u[14:18]) + u[18:]
}
