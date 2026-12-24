// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// adminKeys is the SSH keys of osbcadmin for the API (docs/CONSOLE.md): the helper of the console writes the list, and reads the request that a key be taken away.
type adminKeys struct {
	list, ask string
	owner     int // the user id whose list is believed: root
	wait      time.Duration
	mu        sync.Mutex
}

func (a *adminKeys) List() (spool.AdminKeys, error) { return spool.ReadAdminKeys(a.list, a.owner) }

// Remove writes the request, one at a time, and waits for the answer in the list.
func (a *adminKeys) Remove(ctx context.Context, fingerprint, by string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	r := spool.RemoveKey{ID: hex.EncodeToString(id), Fingerprint: fingerprint, By: by, At: time.Now().UTC()}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(a.ask), ".osbcadmin-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), a.ask)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	defer func() { _ = os.Remove(a.ask) }()
	end := time.NewTimer(a.wait)
	defer end.Stop()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		if l, err := a.List(); err == nil && l.Answer == r.ID {
			if l.Error != "" {
				return &api.ErrAdminKeyRefused{Why: l.Error}
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-end.C:
			return errors.New("the helper of the console does not answer")
		case <-t.C:
		}
	}
}
