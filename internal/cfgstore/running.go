// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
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

// ErrNoRunning says that no configuration was ever committed in the store: there is none to read.
var ErrNoRunning = errors.New("cfgstore: there is no running configuration yet")

// ReadRunningDocument is the document of the running configuration in the store at dir, found from its state file without opening the store (the upgrade
// renders it with the new release); ErrNoRunning when nothing was ever committed. The digest must be a digest; the files are read through the opened folder.
func ReadRunningDocument(dir string) ([]byte, error) {
	r, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoRunning
	}
	if err != nil {
		return nil, errors.New("cfgstore: the store cannot be opened")
	}
	defer func() { _ = r.Close() }()
	if _, err := r.Lstat(stateFile); errors.Is(err, fs.ErrNotExist) && noDocuments(r) {
		return nil, ErrNoRunning
	}
	b, err := readPlain(r, stateFile, maxState)
	if err != nil {
		return nil, errors.New("cfgstore: the state of the store cannot be read")
	}
	var st struct {
		Format   int               `json:"format"`
		Running  string            `json:"running"`
		Versions []json.RawMessage `json:"versions"`
	}
	err = json.Unmarshal(b, &st)
	if err == nil && st.Format != 0 && st.Running == "" && len(st.Versions) == 0 {
		return nil, ErrNoRunning
	}
	if err != nil || !validDigest(st.Running) {
		return nil, errors.New("cfgstore: the state of the store names no running configuration")
	}
	doc, err := readPlain(r, cfgPrefix+st.Running+".json", maxDoc)
	if err != nil {
		return nil, errors.New("cfgstore: the running configuration is not in the store")
	}
	return doc, nil
}

// noDocuments says that the store holds no configuration: with one there and no state, the state was lost.
func noDocuments(r *os.Root) bool {
	d, err := r.Open(".")
	if err != nil {
		return false
	}
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(-1)
	return err == nil && !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, cfgPrefix) })
}

// History is what the state of a store says of its configurations, for a support bundle.
type History struct {
	Running   string    `json:"running,omitempty"`
	Candidate string    `json:"candidate,omitempty"`
	Pending   *Pending  `json:"pending,omitempty"`
	Intent    *Intent   `json:"intent,omitempty"`
	Versions  []Version `json:"versions"` // oldest first
}

// ReadHistory reads the state of the store at dir without opening the store; ErrNoRunning when there is none. Its documents are read with ReadDocument.
func ReadHistory(dir string) (History, error) {
	r, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return History{}, ErrNoRunning
	}
	if err != nil {
		return History{}, errors.New("cfgstore: the store cannot be opened")
	}
	defer func() { _ = r.Close() }()
	if _, err := r.Lstat(stateFile); errors.Is(err, fs.ErrNotExist) {
		return History{}, ErrNoRunning
	}
	var h History
	b, err := readPlain(r, stateFile, maxState)
	if err == nil {
		err = json.Unmarshal(b, &h)
	}
	if err != nil {
		return History{}, errors.New("cfgstore: the state of the store cannot be read")
	}
	return h, nil
}

// ReadDocument reads the document with a digest of the History.
func ReadDocument(dir, digest string) ([]byte, error) {
	if !validDigest(digest) {
		return nil, errors.New("cfgstore: that is no digest")
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cfgstore: the store cannot be opened")
	}
	defer func() { _ = r.Close() }()
	return readPlain(r, cfgPrefix+digest+".json", maxDoc)
}
