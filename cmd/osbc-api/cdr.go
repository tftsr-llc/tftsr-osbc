// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// cdrSet is the call detail records this service reads (docs/CDR.md): the store of the CDR service, which this service only reads, and the copy of the other
// node's records (a pair), which it writes.
type cdrSet struct {
	local, peer *cdr.Store
	peerName    string
	running     func() (config.Config, bool)
}

// openCDR opens the two stores. The CDR service's own is opened read only: only that service writes it (and makes it).
func openCDR(state, localDir, peerName string, running func() (config.Config, bool)) (*cdrSet, error) {
	local, err := cdr.Open(cdr.Options{Dir: localDir, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	o := cdr.Options{Dir: filepath.Join(state, "cdr-peer")}
	if c, ok := running(); ok && c.CDR != nil {
		o.RetentionDays, o.MaxTotalBytes, o.MaxFileBytes, o.Fsync = c.CDR.Retention(), int64(c.CDR.TotalMB())<<20, int64(c.CDR.FileSizeMB())<<20, c.CDR.FsyncMode()
	}
	peer, err := cdr.Open(o)
	if err != nil {
		local.Close()
		return nil, err
	}
	return &cdrSet{local: local, peer: peer, peerName: peerName, running: running}, nil
}

func (c *cdrSet) close() {
	c.local.Close()
	c.peer.Close()
}

// stores is what the cdrs routes read: this node's records first, then the other node's. None while the running configuration says it keeps none.
func (c *cdrSet) stores() []*cdr.Store {
	if cfg, ok := c.running(); ok && !cfg.CDR.On() {
		return nil
	}
	return []*cdr.Store{c.local, c.peer}
}

// source is what the active node tells its standby: the records of the calls it handled.
func (c *cdrSet) source(afterEnd int64, max int) ([]cdr.Record, error) {
	return c.local.Since(afterEnd, max)
}

// adopt takes the records the other node tells into the copy.
func (c *cdrSet) adopt(recs []cdr.Record) error {
	_, err := c.peer.AdoptPeer(recs, c.peerName)
	return err
}

// peerNodeName is how the other node's records are marked: its node id as the script writes it, or "peer" outside a pair.
func peerNodeName(cfg config.Config, ok bool) string {
	if ok && cfg.HA != nil && (cfg.HA.NodeID == 1 || cfg.HA.NodeID == 2) {
		return map[int]string{1: "node2", 2: "node1"}[cfg.HA.NodeID]
	}
	return "peer"
}
