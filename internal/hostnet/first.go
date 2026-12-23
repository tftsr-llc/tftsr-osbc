// SPDX-License-Identifier: AGPL-3.0-only

package hostnet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// WriteFirst writes the network of a system that has never run, for the installer: the keyfiles, and the record that says they are the SBC's own. It runs no
// command and there is nothing to go back to, so it refuses a system that has a record or one of the files.
func (m *Manager) WriteFirst(links []config.Interface) error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	want, err := Keyfiles(links)
	if err != nil {
		return err
	}
	paths := []string{filepath.Join(m.StateDir, recordFile), filepath.Join(m.StateDir, pendingFile)}
	for f := range want {
		paths = append(paths, filepath.Join(m.Dir, f))
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("hostnet: %s exists: this system has a network already", p)
		}
	}
	r := record{Generation: 1, Tag: "installer", Links: map[string]owned{}}
	for _, l := range links {
		r.Links[l.Name] = owned{File: FileName(l.Name), UUID: UUID(l.Name), Kind: l.Kind, Addr: hasAddr(l)}
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return fmt.Errorf("hostnet: %w", err)
	}
	for f, s := range want {
		if err := writeAtomic(filepath.Join(m.Dir, f), []byte(s), FileMode); err != nil {
			return fmt.Errorf("hostnet: %w", err)
		}
	}
	return m.writeJSON(recordFile, r)
}
