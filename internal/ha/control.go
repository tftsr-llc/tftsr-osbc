// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"os"
	"time"
)

// The operator's commands to a running node (docs/MAINTENANCE.md): one socket of the HA service that only the management service's user can use, and one request
// on it. The management service checks who asked and audits it; this side does what the node's own rules allow and gives the reason when they do not.

// ctlSwitchover is the request that asks the active node to hand the role to its standby.
const ctlSwitchover = "switchover"

// ControlSetup is who may use the control socket and where it is.
type ControlSetup struct {
	UID    int
	Socket string
}

// SwitchNode is the part of a node the control socket uses.
type SwitchNode interface{ RequestSwitchover() error }

// Control serves the socket.
type Control struct {
	Socket string
	UID    int
	Node   SwitchNode
	Logf   func(format string, args ...any)
}

// Run serves until ctx is done. The socket is removed when it ends.
func (c *Control) Run(ctx context.Context) error {
	if c.Node == nil || c.Socket == "" {
		return errors.New("ha: the control socket needs a node and a path")
	}
	ln, err := ListenLocal(c.Socket, 0o660) //nolint:contextcheck // made once, nothing waits on it
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(c.Socket) }()
	s := &LocalServer{UID: c.UID, Logf: c.Logf, HandleTimeout: 10 * time.Second,
		Handle: func(_ context.Context, req []byte) ([]byte, error) {
			if string(req) != ctlSwitchover {
				return nil, errors.New("the request is not one this socket takes")
			}
			if err := c.Node.RequestSwitchover(); err != nil {
				return nil, err
			}
			return []byte("asked"), nil
		}}
	return s.Serve(ctx, ln)
}

// AskSwitchover asks the node whose control socket is at path (served by user uid) to hand over. A refusal is a *SyncRefused with the reason; a request that was
// sent and not answered is ErrOutcomeUnknown.
func AskSwitchover(ctx context.Context, path string, uid int) error {
	_, err := LocalCall(ctx, path, uid, []byte(ctlSwitchover), 15*time.Second)
	return err
}
