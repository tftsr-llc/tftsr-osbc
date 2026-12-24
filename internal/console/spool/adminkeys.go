// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"time"
)

// The SSH keys of osbcadmin as the web interface shows them. The keys themselves are in a file of root; the helper of the console writes this list of them, and takes a key away
// when the management service asks for it with a file of its own. The service can add none.
const (
	AdminKeysFile = "/var/lib/osbc-console/admin-keys.json"
	RemoveKeyFile = "/var/lib/osbc/auth/osbcadmin-remove.json" // written by the management service
	RemoveKeyLife = 10 * time.Minute                           // an older request is not carried out: a key that was added again since would go
)

// AdminKey is one key of osbcadmin. User is the user of the web interface who has the same key: it opens the console as osbcadmin.
type AdminKey struct {
	Fingerprint string    `json:"fingerprint"`
	Type        string    `json:"type"`
	Comment     string    `json:"comment,omitempty"`
	Added       time.Time `json:"added"`
	By          string    `json:"by"`
	User        string    `json:"user,omitempty"`
}

// AdminKeys is the file. Answer is what became of the last request of the management service, and Error why it was refused.
type AdminKeys struct {
	Keys   []AdminKey `json:"keys"`
	Answer string     `json:"answer,omitempty"`
	Error  string     `json:"error,omitempty"`
}

// RemoveKey asks for a key to be taken away.
type RemoveKey struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	By          string    `json:"by"`
	At          time.Time `json:"at"`
}

// ReadAdminKeys reads the list. owner is the user id whose file is believed: root.
func ReadAdminKeys(path string, owner int) (AdminKeys, error) {
	var a AdminKeys
	err := readOwn(path, owner, &a)
	return a, err
}

// ReadRemoveKey reads the request. owner is the user id of the management service.
func ReadRemoveKey(path string, owner int) (RemoveKey, error) {
	var r RemoveKey
	err := readOwn(path, owner, &r)
	return r, err
}

func readOwn(path string, owner int, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a path of the SBC
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	bad := errors.New("the file is not one of the console")
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || int(st.Uid) != owner || fi.Size() > 64<<10 {
		return bad
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil || json.Unmarshal(b, v) != nil {
		return bad
	}
	return nil
}
