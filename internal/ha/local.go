// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The unix sockets between osbc-ha and the management service (docs/HA-REPLICATION.md): a request frame (4-byte length and the payload) and an answer frame
// (length, a status byte and the body). Neither side talks to a process of another user: each reads the user id the kernel recorded for the other end
// (SO_PEERCRED), the server before it reads a byte and the client before it sends one.

// ListenLocal listens on the unix socket path with the given mode. A socket that is left over from an earlier run is replaced; anything else at the path (a
// file, a link, a socket of another user) is refused. The folder must be the service's own (closed to others): that is what keeps the path from being swapped.
func ListenLocal(path string, mode os.FileMode) (net.Listener, error) {
	dir := filepath.Dir(path)
	if di, err := os.Lstat(dir); err != nil || !di.IsDir() || di.Mode()&os.ModeSymlink != 0 || di.Mode().Perm()&0o022 != 0 || !ownedByUid(di) {
		return nil, fmt.Errorf("ha: %s must be a real folder of this service that others cannot write to", dir)
	}
	if fi, err := os.Lstat(path); err == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if fi.Mode()&os.ModeSocket == 0 || fi.Mode()&os.ModeSymlink != 0 || !ok || int(st.Uid) != os.Geteuid() {
			return nil, fmt.Errorf("ha: %s exists and is not a socket of this service", path)
		}
		d := net.Dialer{Timeout: 300 * time.Millisecond}
		if c, err := d.DialContext(context.Background(), "unix", path); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("ha: another instance is serving %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func ownedByUid(fi os.FileInfo) bool { //nolint:revive,staticcheck // the name says which id
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// overflowUID is what the kernel reports for a process whose user has no mapping in a user namespace: trusting it would trust all of them.
const overflowUID = 65534

// ErrOutcomeUnknown is an error of a call that had sent its request: whether the other side did what was asked is not known.
var ErrOutcomeUnknown = errors.New("ha: the request was sent and the answer did not come: the outcome is not known")

// maxLocalConns is how many connections are in hand at once (each is a goroutine that reads a request; the handlers run one at a time, the others are told "busy").
const maxLocalConns = 4

// LocalServer answers the requests of the one user that may call it, one at a time.
type LocalServer struct {
	UID int
	// Root also serves root, whom no socket keeps out anyway (a command of the operator on the host). The handler tells the two apart with callerIsRoot.
	Root   bool
	Handle func(ctx context.Context, req []byte) ([]byte, error)
	// Timeout bounds the reading of a request and the writing of the answer; HandleTimeout bounds Handle (a handler that ignores its context is left behind).
	Timeout       time.Duration
	HandleTimeout time.Duration
	// ShutdownWait is how long Serve, when it is stopped, waits for a handler that is still running (a change that is being applied is not cut off by the end of the
	// service); a handler still running after that is left, and said so. Zero is 30 s.
	ShutdownWait time.Duration
	Logf         func(format string, args ...any)
	handlers     sync.WaitGroup // the handlers that are running, those that were timed out and left behind included
	busy         atomic.Bool    // a handler that was timed out may still be running: it is the only one, and nothing else is started until it is done
}

// Serve accepts on ln until ctx is done, then closes it. A LocalServer is served once (its count of handlers is not reused). A listener that is closed by anyone else ends it with net.ErrClosed.
func (s *LocalServer) Serve(ctx context.Context, ln net.Listener) error {
	if s.Handle == nil || s.UID < 0 || s.UID == overflowUID {
		return errors.New("ha: the local server needs a handler and a user")
	}
	to, hto := s.Timeout, s.HandleTimeout
	if to <= 0 {
		to = 10 * time.Second
	}
	if hto <= 0 {
		hto = 2 * time.Minute
	}
	logf := s.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer func() {
		close(stop)
		wg.Wait()
		s.waitHandlers(logf)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stop:
		}
	}()
	var sem slots
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if !sem.acquire() { // more than are in hand: the caller sees the end of the connection and asks again
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer sem.release()
			if err := s.serveOne(ctx, c, to, hto); err != nil {
				logf("ha: local socket: %v", err)
			}
			_ = c.Close()
		}()
	}
}

// waitHandlers waits for the handlers that are running, for ShutdownWait at most.
func (s *LocalServer) waitHandlers(logf func(string, ...any)) {
	wait := s.ShutdownWait
	if wait <= 0 {
		wait = 30 * time.Second
	}
	done := make(chan struct{})
	go func() { s.handlers.Wait(); close(done) }()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		logf("ha: local socket: a request was still being handled after %s and is left running", wait)
	}
}

// slots is a counter of the places in use.
type slots struct{ n atomic.Int32 }

func (s *slots) acquire() bool {
	if s.n.Add(1) > maxLocalConns {
		s.n.Add(-1)
		return false
	}
	return true
}

func (s *slots) release() { s.n.Add(-1) }

func (s *LocalServer) serveOne(ctx context.Context, c net.Conn, to, hto time.Duration) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix connection")
	}
	uid, err := peerUID(uc)
	if err != nil {
		return err
	}
	if uid != s.UID && (!s.Root || uid != 0) {
		return fmt.Errorf("a connection of user %d (only %d is served)", uid, s.UID)
	}
	_ = c.SetDeadline(time.Now().Add(to))
	req, err := readPlain(c, MaxSyncFrame)
	if err != nil {
		return err
	}
	if ctx.Err() != nil { // the service is stopping: nothing new is started that the stop would then wait for
		_ = c.SetDeadline(time.Now().Add(to))
		return writePlain(c, append([]byte{answerRefused}, "busy: the service is stopping"...))
	}
	if !s.busy.CompareAndSwap(false, true) {
		_ = c.SetDeadline(time.Now().Add(to))
		return writePlain(c, append([]byte{answerRefused}, "busy: an earlier request is still running"...))
	}
	hctx, cancel := context.WithTimeout(context.WithValue(ctx, callerKey{}, uid), hto)
	defer cancel()
	type result struct {
		out []byte
		err error
	}
	rc := make(chan result, 1)
	s.handlers.Add(1)
	go func() {
		defer s.handlers.Done()
		defer s.busy.Store(false)
		o, e := s.Handle(hctx, req)
		rc <- result{o, e}
	}()
	var out []byte
	var herr error
	select {
	case r := <-rc:
		out, herr = r.out, r.err
	case <-hctx.Done():
		herr = errors.New("timed out: the outcome is not known")
	}
	if herr == nil && len(out) > MaxSyncFrame {
		herr = errors.New("the answer is too long")
	}
	_ = c.SetDeadline(time.Now().Add(to))
	if herr != nil {
		reason := herr.Error()
		if len(reason) > maxReason {
			reason = reason[:maxReason]
		}
		return writePlain(c, append([]byte{answerRefused}, reason...))
	}
	return writePlain(c, append([]byte{answerOK}, out...))
}

type callerKey struct{}

// callerIsRoot says whether the request that is being handled came from root.
func callerIsRoot(ctx context.Context) bool {
	uid, ok := ctx.Value(callerKey{}).(int)
	return ok && uid == 0
}

// LocalCall sends req to the server at path, which must be run by user uid, and returns its answer.
func LocalCall(ctx context.Context, path string, uid int, req []byte, timeout time.Duration) ([]byte, error) {
	if len(req) > MaxSyncFrame {
		return nil, errors.New("ha: the request is over the limit")
	}
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, errors.New("ha: not a unix connection")
	}
	got, err := peerUID(uc)
	if err != nil {
		return nil, err
	}
	if got != uid {
		return nil, fmt.Errorf("ha: the socket is served by user %d, not %d", got, uid)
	}
	dl, _ := ctx.Deadline()
	_ = c.SetDeadline(dl)
	go func() {
		<-ctx.Done()
		_ = c.SetDeadline(time.Now())
	}()
	if err := writePlain(c, req); err != nil {
		return nil, err
	}
	ans, err := readPlain(c, MaxSyncFrame+1)
	if err != nil {
		return nil, fmt.Errorf("%w (%w)", ErrOutcomeUnknown, err)
	}
	if len(ans) == 0 {
		return nil, errors.New("ha: an empty answer")
	}
	switch ans[0] {
	case answerOK:
		return ans[1:], nil
	case answerRefused:
		return nil, &SyncRefused{Reason: cleanReason(ans[1:])}
	}
	return nil, errors.New("ha: an answer of a kind that is not known")
}

func writePlain(c net.Conn, payload []byte) error {
	out := make([]byte, 4, 4+len(payload))
	binary.BigEndian.PutUint32(out, uint32(len(payload))) //nolint:gosec // checked against the limits by the callers
	_, err := c.Write(append(out, payload...))
	return err
}

func readPlain(c net.Conn, max int) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > uint32(max) { //nolint:gosec // a small positive limit
		return nil, errors.New("ha: a frame over the limit")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return b, nil
}
