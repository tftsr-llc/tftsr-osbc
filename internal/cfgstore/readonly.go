// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"io/fs"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ReadOnly is what the store in a folder holds, read beside the service that owns it: the running configuration (nil: none) and the versions, oldest first. Nothing is
// written and no lock is taken: a document that a commit takes away in the middle is read again.
func ReadOnly(dir string) (run *config.Config, versions []Version, err error) {
	for range 5 {
		s := &Store{dir: dir}
		if err = s.load(); err == nil {
			return s.run, s.st.Versions, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, nil, err
}

// VersionConfig is the configuration of a version, to be put in the candidate.
func (s *Store) VersionConfig(n int) (config.Config, error) {
	for _, v := range s.Versions() {
		if v.N == n {
			return s.readDoc(v.Digest)
		}
	}
	return config.Config{}, ErrNotFound
}
