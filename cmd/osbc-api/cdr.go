// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// cdrSet is the call detail records this service reads (docs/CDR.md): the store of the CDR service, which this service only reads, and the copy of the other
// node's records (a pair), which it writes.
type cdrSet struct {
	local, peer *cdr.Store
	peerName    string
	running     func() (config.Config, bool)
	logf        func(format string, args ...any)
	stop        context.CancelFunc
	done        chan struct{}
	conflicts   int // logged so far (maintain)

	ownMu sync.Mutex
	walk  *cdr.Walk // where the active node is in its look at this node's own records
}

// start runs the maintenance every `every` until ctx ends or the set is closed.
func (c *cdrSet) start(ctx context.Context, every time.Duration) {
	ctx, c.stop = context.WithCancel(ctx)
	c.done = make(chan struct{})
	go func() { defer close(c.done); c.run(ctx, every) }()
}

// cdrNow is the clock of the copy of the other node's records (a variable so that a test can set it).
var cdrNow = time.Now

// cdrMaintainEvery is how often the copy of the other node's records is pruned, and the limits are read again from the configuration that is running.
const cdrMaintainEvery = time.Hour

// openCDR opens the two stores. The CDR service's own is opened read only: only that service writes it (and makes it).
func openCDR(state, localDir, peerName string, running func() (config.Config, bool)) (*cdrSet, error) {
	local, err := cdr.Open(cdr.Options{Dir: localDir, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	o := cdr.Options{Dir: filepath.Join(state, "cdr-peer"), Now: cdrNow}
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

// maintain reads the limits of the running configuration again and prunes the copy of the other node's records: what is past the retention is removed, and an open
// file a day old is closed, though no record comes. It does so whether or not records are kept (a section that switches them off does not keep what was).
func (c *cdrSet) maintain() {
	if cfg, ok := c.running(); ok {
		c.peer.SetLimits(cdr.Options{RetentionDays: cfg.CDR.Retention(), MaxTotalBytes: int64(cfg.CDR.TotalMB()) << 20, MaxFileBytes: int64(cfg.CDR.FileSizeMB()) << 20, Fsync: cfg.CDR.FsyncMode()})
	}
	if err := c.peer.Prune(); err != nil && c.logf != nil {
		c.logf("osbc-api: the copy of the call records was not pruned: %v", err)
	}
	if n := c.local.Conflicts(); n > c.conflicts && c.logf != nil {
		c.logf("osbc-api: %d call records of the other node have the identifier of a record of this node and say another call: this node's own are shown", n)
		c.conflicts = n
	}
}

// run maintains the copy now and every `every` until ctx ends.
func (c *cdrSet) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		c.maintain()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *cdrSet) close() {
	if c.stop != nil {
		c.stop()
		<-c.done
	}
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

// own gives the active node the marks of the next part of the records this node made, the newest first; from the start when it says so, or when this service has started since.
func (c *cdrSet) own(start bool) ([]cdr.Mark, error) {
	c.ownMu.Lock()
	defer c.ownMu.Unlock()
	if start || c.walk == nil {
		c.walk = c.local.Walk()
	}
	return c.walk.Next(cdr.MaxMarks)
}

// give gives the active node the records of the marks, as many as one answer holds.
func (c *cdrSet) give(marks []cdr.Mark) ([]cdr.Record, error) {
	all := make([]bool, len(marks))
	for i := range all {
		all[i] = true
	}
	recs, err := c.local.Walk().Fetch(marks, all)
	if err != nil {
		return nil, err
	}
	return cdr.Batch(recs), nil
}

// adopt takes the records the other node tells into the copy.
func (c *cdrSet) adopt(recs []cdr.Record) error {
	before := c.peer.PeerSkipped()
	_, err := c.peer.AdoptPeer(recs, c.peerName)
	if n := c.peer.PeerSkipped() - before; n > 0 && c.logf != nil {
		c.logf("osbc-api: %d call records of the other node were skipped (a kind this version does not know: is it a newer version?)", n)
	}
	return err
}

// adoptOld takes the records of the other node's past that the copy lacks.
func (c *cdrSet) adoptOld(recs []cdr.Record) error {
	before := c.peer.PeerSkipped()
	_, err := c.peer.AdoptOld(recs, c.peerName)
	if n := c.peer.PeerSkipped() - before; n > 0 && c.logf != nil {
		c.logf("osbc-api: %d old call records of the other node were skipped (a kind this version does not know: is it a newer version?)", n)
	}
	return err
}

// peerNodeName is how the other node's records are marked: its node id as the script writes it, or "peer" outside a pair.
func peerNodeName(cfg config.Config, ok bool) string {
	if ok && cfg.HA != nil && (cfg.HA.NodeID == 1 || cfg.HA.NodeID == 2) {
		return map[int]string{1: "node2", 2: "node1"}[cfg.HA.NodeID]
	}
	return "peer"
}
