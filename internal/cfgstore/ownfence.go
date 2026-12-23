// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

// SetOwnUUID sets the question what machine this is (its SMBIOS system UUID, which only root can read). It is asked when a person changes ha.fence, with the store
// not locked: it may take seconds. With no answer the fence is not checked.
func (s *Store) SetOwnUUID(f func() (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ownUUID = f
}

// fenceReady refuses a commit or a rollback of a person that brings a fence of this very machine. What runs already is not refused, so that a node with such a
// fence can still be changed. The caller holds commitMu and not s.mu.
func (s *Store) fenceReady(c config.Config) error {
	s.mu.Lock()
	run, ask := s.run, s.ownUUID
	s.mu.Unlock()
	if ask == nil || c.HA == nil || c.HA.Fence == nil || (run != nil && run.HA != nil && reflect.DeepEqual(run.HA.Fence, c.HA.Fence)) {
		return nil
	}
	own, err := ask()
	if err != nil {
		return nil //nolint:nilerr // not known
	}
	if err := ownFence(c, own); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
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
