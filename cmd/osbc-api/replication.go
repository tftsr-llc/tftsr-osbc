// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"os"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
)

// replicationOpts is what the replication of the configuration needs (docs/HA-REPLICATION.md): the status file of the HA service and its user, and the two sockets.
type replicationOpts struct {
	statusFile  string // the status file of osbc-ha
	syncSock    string // osbc-ha's, which this service calls
	replicaSock string // this service's, which osbc-ha calls
	haUser      string
	uidOf       func(name string) (int, error)
	logf        func(format string, args ...any)
}

// newReplicationRole reads the node's role from the status file of the HA service, which must be that user's.
func newReplicationRole(o replicationOpts) func() (string, error) {
	return func() (string, error) {
		uid, err := o.uidOf(o.haUser)
		if err != nil {
			return "", err
		}
		ns, _, err := ha.ReadNode(o.statusFile, time.Now(), uid)
		if err != nil {
			return "", err
		}
		return ns.Role, nil
	}
}

// newStandbyGate says whether the node is the standby: its status is fresh and says so. Anything else (an old status, no status, another role) is "no".
func newStandbyGate(role func() (string, error)) func() bool {
	return func() bool {
		r, err := role()
		return err == nil && r == "standby"
	}
}

type stagedStore interface {
	Staged() (string, bool)
	DropStaged() error
}

// dropOnce forgets a staged version when the node is the active one: what was offered and never confirmed is not applied by a node that has taken over.
func dropOnce(s stagedStore, role func() (string, error), logf func(string, ...any)) {
	r, err := role()
	if err != nil || r != "active" {
		return
	}
	if _, ok := s.Staged(); !ok {
		return
	}
	if err := s.DropStaged(); err != nil {
		logf("osbc-api: replication: the staged version could not be dropped: %v", err)
	}
}

const replicationRetry = 10 * time.Second

// startReplication starts the node's side of the replication: the receiver (the standby's store opened to the active node's offers), the sender (the active
// node's pushes) and the drop of a version that was never applied. It returns the alarms of the sender, and a function that stops it all and waits. With no
// service user to trust it does nothing and says so (conds is nil).
func startReplication(ctx context.Context, cs *cfgstore.Store, o replicationOpts) (conds func() []alarm.Condition, stop func()) {
	uid, err := o.uidOf(o.haUser)
	if err != nil || uid <= 0 || uid == 65534 || uid == os.Geteuid() {
		o.logf("osbc-api: no replication of the configuration: the user %q is not known, is root, the unmapped user or this service's own", o.haUser)
		return nil, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	o.uidOf = func(string) (int, error) { return uid, nil } // the user that was checked is the one that is trusted from here on
	role := newReplicationRole(o)
	cs.SetStandby(newStandbyGate(role))
	var wg sync.WaitGroup
	snd := &replica.Sender{
		Running: cs.Running, Role: role, Now: time.Now, Logf: o.logf,
		Call: func(ctx context.Context, req []byte) ([]byte, error) {
			return ha.LocalCall(ctx, o.syncSock, uid, req, ha.ForwardWait)
		},
	}
	wg.Add(3)
	go func() { defer wg.Done(); snd.Run(ctx) }()
	go func() {
		defer wg.Done()
		t := time.NewTicker(replica.Tick)
		defer t.Stop()
		for {
			dropOnce(cs, role, o.logf)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	go func() { // the receiver: the socket may not be there yet at boot, so it is tried again
		defer wg.Done()
		for ctx.Err() == nil {
			ln, err := ha.ListenLocal(o.replicaSock, 0o660) //nolint:contextcheck // made once per try
			if err == nil {
				srv := &ha.LocalServer{UID: uid, Handle: cfgstore.ReplicaHandler(cs, "replica", o.logf), Logf: o.logf}
				_ = srv.Serve(ctx, ln) // closing the listener removes the socket
			} else {
				o.logf("osbc-api: replication: the receiving socket: %v", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(replicationRetry):
			}
		}
	}()
	return snd.Conditions, func() { cancel(); wg.Wait() }
}

func uidOf(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}
