// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// RunningDocument is the path of the document of the running configuration in the store at dir, found from its state file without opening the store (the
// upgrade renders it with the new release). The digest must be a digest and the document must be a plain file.
func RunningDocument(dir string) (string, error) {
	f, err := os.Open(filepath.Join(dir, stateFile)) //nolint:gosec // the store's own state file
	if err != nil {
		return "", errors.New("cfgstore: the state of the store cannot be read")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || len(b) > maxState {
		return "", errors.New("cfgstore: the state of the store cannot be read")
	}
	var st struct {
		Running string `json:"running"`
	}
	if err := json.Unmarshal(b, &st); err != nil || !validDigest(st.Running) {
		return "", errors.New("cfgstore: the state of the store names no running configuration")
	}
	p := filepath.Join(dir, cfgPrefix+st.Running+".json")
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("cfgstore: the running configuration is not in the store")
	}
	return p, nil
}
