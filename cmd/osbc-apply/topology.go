// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// topologyKeyPath is where a single SBC keeps the key of its topology masking, under the root: in the helper's own directory (osbc-apply.service's
// StateDirectory), which only root reads.
const topologyKeyPath = "var/lib/osbc-apply/topology.key"

var topologyKeyLine = regexp.MustCompile(`^[0-9a-f]{64}\n$`)

// topologyKey is the key of the topology masking for the configuration, or "" when it does not hide the topology or the key cannot be had (with the reason on
// the log: the configuration is then not rendered, render.ErrTopologyKey, rather than rendered without the masking it was asked for).
//
// A pair derives it from the session database password it shares (ha.TopologyKey), so both nodes read each other's headers and nothing is kept. A single SBC
// makes one the first time and keeps it, so a restart or a new configuration does not strand the calls in progress. A file that is damaged or is a link is
// replaced by a new key and the log says so.
func topologyKey(root string, c config.Config, sessionPassword string, log io.Writer) string {
	if c.TopologyHiding == nil {
		return ""
	}
	if c.HA != nil {
		k, err := ha.TopologyKey(sessionPassword)
		if err != nil {
			_, _ = fmt.Fprintln(log, "osbc-apply: no key for the topology masking of the pair:", err)
			return ""
		}
		return k
	}
	path := filepath.Join(root, topologyKeyPath)
	if b, err := readTopologyKey(path); err == nil && topologyKeyLine.Match(b) {
		return string(b[:64])
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintln(log, "osbc-apply: the key of the topology masking cannot be used, a new one is made:", err)
	} else if err == nil {
		_, _ = fmt.Fprintln(log, "osbc-apply: the key file of the topology masking is damaged, a new key is made")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		_, _ = fmt.Fprintln(log, "osbc-apply: no key for the topology masking:", err)
		return ""
	}
	k := hex.EncodeToString(raw)
	if err := writeTopologyKey(path, k+"\n"); err != nil {
		_, _ = fmt.Fprintln(log, "osbc-apply: the key of the topology masking cannot be kept:", err)
		return ""
	}
	return k
}

// readTopologyKey reads the file without following a link, and no more than a key and a line end and a little more (so a long file is seen as damaged).
func readTopologyKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the fixed path of the helper's own directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, 130))
}

// writeTopologyKey puts the key in place whole or not at all: a file of its own beside it (made for this, never one that was there), then a rename over the
// old file or link. The mode is 0600 and the directory 0700.
func writeTopologyKey(path, body string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".topology-key-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
