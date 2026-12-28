// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The times of one replication request, from the inside out: the standby's management service has handlerTime to do what it is asked, the relay of the standby
// waits for it a little less than the transport lets a handler run, the relay of the active node waits for the transport, and the active node's management
// service waits for its relay (the callers of the socket use ForwardWait).
const (
	forwardHandler = 160 * time.Second // the active node's relay serves its management service's request for this long (the transport client waits 150 s)
	// ForwardWait is how long the management service waits for the answer of its relay: longer than all of the above.
	ForwardWait = 170 * time.Second
)

// peerHandlerWait is how long the standby's relay waits for its management service: less than the transport lets a handler run (90 s). A variable for tests.
var peerHandlerWait = 80 * time.Second

// Relay is the part of osbc-ha that carries the replication between the management service and the peer's: a request on OutSocket (the management service calls) is
// sent to the peer over the link with the key of the pair, and a request that comes from the peer on the link is handed to the management service on InSocket.
// It holds the key; the management service never does.
type Relay struct {
	Key          []byte
	Self, PeerID int
	// Listen is where this node listens for the peer (its own address on the link, port 7912); Peer is where the peer listens. Local, if set, is the source address
	// of the requests to the peer.
	Listen netip.AddrPort
	Peer   netip.AddrPort
	Local  netip.Addr
	// OutSocket is made and served here (mode 0660); InSocket is the management service's, which it makes and serves.
	OutSocket, InSocket string
	// APIUID is the user of the management service: the only one that may call OutSocket, and the one that must be serving InSocket.
	APIUID int
	Logf   func(format string, args ...any)
	// OnSwitchRequest is what the node does with the request of its peer's standby to be handed the role (Node.RequestSwitchoverFromPeer). It is answered here, by
	// the HA service, and never goes to the management service. Nil: the request is refused.
	OnSwitchRequest func() error
	// OnSwitchConfirmed is OnSwitchRequest with the phrase that a person typed on the standby (Node.RequestSwitchoverFromPeerConfirmed).
	OnSwitchConfirmed func(phrase string) error
}

// switchRequestMsg is the request of a standby to the active node to hand over the role. It carries nothing: who sends it is proved by the key of the pair (the
// handshake binds the ids and a nonce of the receiver, so a recording of it cannot be played again), and whether that node is a standby is what the receiver
// sees of it in the heartbeats. The management service never sees it.
var switchRequestMsg = []byte("osbc-ha/switchover-request/v1")

// AskPeerSwitch asks the peer, which should be the active node, to hand the role to this node. A refusal is a *SyncRefused with its reason.
func (r *Relay) AskPeerSwitch(ctx context.Context) error { return r.AskPeerSwitchConfirmed(ctx, "") }

// AskPeerSwitchConfirmed is AskPeerSwitch with the phrase that a person typed (empty: none, and the request is the one that every version knows).
func (r *Relay) AskPeerSwitchConfirmed(ctx context.Context, phrase string) error {
	msg := switchRequestMsg
	if phrase != "" {
		msg = append(append([]byte{}, msg...), " "+phrase...)
	}
	client := &SyncClient{Key: r.Key, Self: r.Self, PeerID: r.PeerID, Peer: r.Peer, Local: r.Local, Timeout: forwardWait - time.Second}
	_, err := client.Call(ctx, msg)
	var re *SyncRefused
	switch {
	case err == nil, errors.As(err, &re):
		return err
	}
	if r.Logf != nil {
		r.Logf("osbc-ha: the peer could not be asked for a switchover: %v", err)
	}
	return &SyncRefused{Reason: "timed out: the other node did not answer, so the outcome is not known: look at the status of the pair"}
}

func (r *Relay) check() error {
	if err := checkKey(r.Key); err != nil {
		return err
	}
	if err := checkIDs(r.Self, r.PeerID); err != nil {
		return err
	}
	switch {
	case !r.Listen.IsValid() || r.Listen.Port() == 0 || !r.Peer.IsValid() || r.Peer.Port() == 0:
		return errors.New("ha: the relay needs its own address and the peer's, with ports")
	case r.OutSocket == "" || r.InSocket == "" || filepath.Clean(r.OutSocket) == filepath.Clean(r.InSocket):
		return errors.New("ha: the relay needs two different sockets")
	case r.APIUID <= 0 || r.APIUID == overflowUID || r.APIUID == os.Geteuid():
		return errors.New("ha: the relay needs the user of the management service (not root)")
	case r.Logf == nil:
		return errors.New("ha: the relay needs a log")
	}
	return nil
}

// What the relay puts before a reason it hands to the management service, so that the peer's refusal and a failure to reach the peer are not taken for each other.
const (
	RelayPeerPrefix        = "peer: "
	RelayUnreachablePrefix = "unreachable: "
)

// Run serves both ways until ctx is done or one of them cannot go on. The socket is removed when it ends.
func (r *Relay) Run(ctx context.Context) error {
	if err := r.check(); err != nil {
		return err
	}
	// the peer's port first: once the socket is there, this node can answer its peer
	tln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", r.Listen.String())
	if err != nil {
		return err
	}
	uln, err := ListenLocal(r.OutSocket, 0o660) //nolint:contextcheck // made once, nothing waits on it
	if err != nil {
		_ = tln.Close()
		return err
	}
	defer func() { _ = os.Remove(r.OutSocket) }()
	rl := &rateLog{logf: r.Logf, now: time.Now}
	client := &SyncClient{Key: r.Key, Self: r.Self, PeerID: r.PeerID, Peer: r.Peer, Local: r.Local, Timeout: defaultClientTime}
	out := &LocalServer{UID: r.APIUID, HandleTimeout: forwardHandler, Logf: r.Logf,
		Handle: func(ctx context.Context, req []byte) ([]byte, error) {
			if bytes.HasPrefix(req, switchRequestMsg) {
				return nil, errors.New("this request is the HA service's own") // the management service does not send it through here
			}
			ans, err := client.Call(ctx, req)
			var re *SyncRefused
			switch {
			case err == nil:
				return ans, nil
			case errors.As(err, &re):
				return nil, errors.New(RelayPeerPrefix + re.Reason) // the peer's own answer
			}
			rl.err(fmt.Errorf("the peer could not be asked: %w", err)) // what the host said stays in this log, not in the answer
			return nil, errors.New(RelayUnreachablePrefix + "the peer did not answer")
		}}
	in := &SyncServer{Key: r.Key, Self: r.Self, PeerID: r.PeerID, Peer: r.Peer.Addr(), Logf: r.Logf, HandleTimeout: defaultHandleTime,
		Handle: func(ctx context.Context, req []byte) ([]byte, error) {
			if phrase, ok := bytes.CutPrefix(req, switchRequestMsg); ok && (len(phrase) == 0 || phrase[0] == ' ' && len(phrase) <= maxPhrase) {
				ask := r.OnSwitchRequest
				if len(phrase) > 0 {
					ask = nil
					if r.OnSwitchConfirmed != nil {
						ask = func() error { return r.OnSwitchConfirmed(string(phrase[1:])) }
					}
				}
				if ask == nil {
					return nil, errors.New("this node does not take a request for a switchover")
				}
				if err := ask(); err != nil {
					rl.err(fmt.Errorf("node %d asked for a switchover and was refused: %w", r.PeerID, err))
					return nil, err
				}
				r.Logf("osbc-ha: node %d, the standby, asked for a switchover over the pair link: taken", r.PeerID)
				return []byte("asked"), nil
			}
			out, err := LocalCall(ctx, r.InSocket, r.APIUID, req, peerHandlerWait)
			var re *SyncRefused
			if errors.As(err, &re) {
				return nil, errors.New(re.Reason) // the management service's reason, as it gave it
			}
			if err != nil {
				rl.err(fmt.Errorf("the management service did not take a request of the peer: %w", err)) // what the host said stays in this log, not in the answer
				if errors.Is(err, ErrOutcomeUnknown) {
					return nil, errors.New("the management service of the standby did not answer in time: the outcome is not known")
				}
				return nil, errors.New("the management service of the standby could not be reached")
			}
			return out, nil
		}}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs <- out.Serve(ctx, uln) }()
	go func() { defer wg.Done(); errs <- in.Serve(ctx, tln) }()
	first := <-errs
	cancel()
	wg.Wait()
	return first
}

// RelaySetup is what the relay needs besides the runtime: who the management service is and where the sockets are.
type RelaySetup struct {
	APIUID              int
	OutSocket, InSocket string
}

// retryRelayFor is how long the relay waits before it tries again after it could not go on (a folder that is not there yet, a socket that is taken).
var retryRelayFor = 10 * time.Second

// Keep runs the relay until ctx is done, starting it again after a failure: replication is not the heartbeats' business, and a relay that cannot run must not
// stop a node from failing over.
func (r *Relay) Keep(ctx context.Context) {
	log := &rateLog{logf: r.Logf, now: time.Now}
	for ctx.Err() == nil {
		if err := r.Run(ctx); err != nil && ctx.Err() == nil {
			log.err(fmt.Errorf("the replication relay: %w", err))
		}
		select {
		case <-ctx.Done():
		case <-time.After(retryRelayFor):
		}
	}
}
