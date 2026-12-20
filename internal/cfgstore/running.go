// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
)

// readPlain reads a plain file of the store through the opened store folder: it never follows a link, never blocks on a pipe, and reads at most max bytes. The
// store folder belongs to the service user, and this runs as root.
func readPlain(r *os.Root, name string, max int64) ([]byte, error) {
	li, err := r.Lstat(name)
	if err != nil || !li.Mode().IsRegular() {
		return nil, errors.New("not a plain file")
	}
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(li, fi) || fi.Size() > max {
		return nil, errors.New("not the plain file it was seen to be, or too big")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("too big")
	}
	return b, nil
}

// ReadRunningDocument is the document of the running configuration in the store at dir, found from its state file without opening the store (the upgrade
// renders it with the new release). The digest must be a digest; the files are read through the opened folder.
func ReadRunningDocument(dir string) ([]byte, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cfgstore: the store cannot be opened")
	}
	defer func() { _ = r.Close() }()
	b, err := readPlain(r, stateFile, maxState)
	if err != nil {
		return nil, errors.New("cfgstore: the state of the store cannot be read")
	}
	var st struct {
		Running string `json:"running"`
	}
	if err := json.Unmarshal(b, &st); err != nil || !validDigest(st.Running) {
		return nil, errors.New("cfgstore: the state of the store names no running configuration")
	}
	doc, err := readPlain(r, cfgPrefix+st.Running+".json", maxDoc)
	if err != nil {
		return nil, errors.New("cfgstore: the running configuration is not in the store")
	}
	return doc, nil
}
