// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// The operator's commands to a running node (docs/MAINTENANCE.md): one socket of the HA service that only the management service's user can use, and one request
// on it, apart from root on the host, who may ask for a takeover while the management service does not run. The management service checks who asked and audits it; this side does what the node's own rules allow and gives the reason when they do not.

// ctlSwitchover is the request that asks the active node to hand the role to its standby.
const ctlSwitchover = "switchover"

// ctlTakeover asks this node, a standby, to take over by hand; the phrase that the person typed follows it after a space.
const ctlTakeover = "takeover"

// ControlSetup is who may use the control socket and where it is.
type ControlSetup struct {
	UID    int
	Socket string
}

// SwitchNode is the part of a node the control socket uses.
type SwitchNode interface{ RequestSwitchover() error }

// roleReader is what a node can also say of itself: its role and whether it is quiesced.
type roleReader interface{ State() State }

// takeoverNode is a node that can take over by hand.
type takeoverNode interface{ RequestTakeover() error }

// confirmNode is a node that takes the phrase of a person who hands the role over although calls lose their audio (pairmedia.go).
type confirmNode interface {
	RequestSwitchoverConfirmed(phrase string) error
}

// maxPhrase is the longest phrase that is taken with a request.
const maxPhrase = 64

// forwardWait is how long a standby waits for the active node's answer to the request it forwards (less than the time the socket gives a request).
const forwardWait = 8 * time.Second

// Control serves the socket.
type Control struct {
	Socket string
	UID    int
	Node   SwitchNode
	// Forward, when set, is what a standby does with the request: it asks the active node, over the link of the pair, to hand the role to it. Without it a
	// standby answers as the node itself does (it is not the active node).
	Forward func(ctx context.Context) error
	// ForwardConfirmed is Forward with the phrase that a person typed.
	ForwardConfirmed func(ctx context.Context, phrase string) error
	Logf             func(format string, args ...any)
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
	s := &LocalServer{UID: c.UID, Root: true, Logf: c.Logf, HandleTimeout: 10 * time.Second,
		Handle: func(ctx context.Context, req []byte) ([]byte, error) {
			if verb, phrase, _ := strings.Cut(string(req), " "); verb == ctlTakeover {
				return c.takeover(ctx, phrase)
			}
			if callerIsRoot(ctx) && c.UID != 0 {
				return nil, errors.New("on the host only the takeover is asked here")
			}
			if b, ok, err := settingsRequest(c.Node, string(req)); ok {
				return b, err
			}
			verb, phrase, _ := strings.Cut(string(req), " ")
			if verb != ctlSwitchover || len(phrase) > maxPhrase {
				return nil, errors.New("the request is not one this socket takes")
			}
			if rr, ok := c.Node.(roleReader); ok && c.Forward != nil {
				if st := rr.State(); st.Role == Standby {
					if st.Quiesced {
						return nil, errors.New("this standby is quiesced: resume it first, then ask the pair to switch over to it")
					}
					fctx, cancel := context.WithTimeout(ctx, forwardWait)
					defer cancel()
					if phrase != "" && c.ForwardConfirmed != nil {
						return []byte("asked"), c.ForwardConfirmed(fctx, phrase)
					}
					if err := c.Forward(fctx); err != nil {
						return nil, err
					}
					return []byte("asked"), nil
				}
			}
			ask := c.Node.RequestSwitchover
			if cn, ok := c.Node.(confirmNode); ok && phrase != "" {
				ask = func() error { return cn.RequestSwitchoverConfirmed(phrase) }
			}
			if err := ask(); err != nil {
				return nil, err
			}
			return []byte("asked"), nil
		}}
	return s.Serve(ctx, ln)
}

// takeover hands the statement of a person to the node. Who made it is in the audit log of the management service, or is root on this host: the journal of this
// service says which, and what came of it.
func (c *Control) takeover(ctx context.Context, phrase string) ([]byte, error) {
	t, ok := c.Node.(takeoverNode)
	switch {
	case !ok:
		return nil, errors.New("this node cannot take over by hand")
	case phrase != TakeoverPhrase:
		return nil, fmt.Errorf("the phrase that confirms that the other node is powered off is %q", TakeoverPhrase)
	}
	from := "through the management service"
	if callerIsRoot(ctx) {
		from = "by root on this host"
	}
	err := t.RequestTakeover()
	if c.Logf != nil {
		if err != nil {
			c.Logf("osbc-ha: a takeover by hand was asked %s and refused: %v", from, err)
		} else {
			c.Logf("osbc-ha: a takeover by hand was asked %s, with the statement that the other node is powered off: this node listens for it once more and then takes over", from)
		}
	}
	if err != nil {
		return nil, err
	}
	return []byte("asked"), nil
}

// AskTakeover asks the standby whose control socket is at path (served by user uid) to take over by hand, after a person typed TakeoverPhrase. The answers are as
// those of AskSwitchover.
func AskTakeover(ctx context.Context, path string, uid int) error {
	_, err := LocalCall(ctx, path, uid, []byte(ctlTakeover+" "+TakeoverPhrase), 15*time.Second)
	return err
}

// AskSwitchover asks the node whose control socket is at path (served by user uid) to hand over. A refusal is a *SyncRefused with the reason; a request that was
// sent and not answered is ErrOutcomeUnknown.
func AskSwitchover(ctx context.Context, path string, uid int) error {
	_, err := LocalCall(ctx, path, uid, []byte(ctlSwitchover), 15*time.Second)
	return err
}

// AskSwitchoverConfirmed is AskSwitchover with the phrase that the refusal named and a person typed.
func AskSwitchoverConfirmed(ctx context.Context, path string, uid int, phrase string) error {
	_, err := LocalCall(ctx, path, uid, []byte(ctlSwitchover+" "+phrase), 15*time.Second)
	return err
}
