// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func dialUnix(p string) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(context.Background(), "unix", p)
}

func listenUnix(p string) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(context.Background(), "unix", p)
}

// sockPath is a short path (a unix socket's path is limited to about 100 bytes).
func sockPath(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "ohl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "s.sock")
}

// asUID makes the credentials check of the test say that the other end is uid.
func asUID(t *testing.T, uid int) {
	t.Helper()
	old := peerUID
	peerUID = func(*net.UnixConn) (int, error) { return uid, nil }
	t.Cleanup(func() { peerUID = old })
}

func startLocal(t *testing.T, uid int, h func(context.Context, []byte) ([]byte, error)) string {
	t.Helper()
	p := sockPath(t)
	ln, err := ListenLocal(p, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	s := &LocalServer{UID: uid, Handle: h}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return p
}

func echo(_ context.Context, req []byte) ([]byte, error) { return append([]byte("re:"), req...), nil }

func TestLocalRoundTrip(t *testing.T) {
	asUID(t, 1234)
	p := startLocal(t, 1234, echo)
	out, err := LocalCall(context.Background(), p, 1234, []byte("hi"), 5*time.Second)
	if err != nil || string(out) != "re:hi" {
		t.Fatalf("%q %v", out, err)
	}
	if out, err := LocalCall(context.Background(), p, 1234, nil, 5*time.Second); err != nil || string(out) != "re:" {
		t.Fatalf("empty: %q %v", out, err)
	}
}

func TestLocalServerRefusesAnotherUser(t *testing.T) {
	asUID(t, 999)
	called := make(chan struct{}, 1)
	p := startLocal(t, 1234, func(context.Context, []byte) ([]byte, error) { called <- struct{}{}; return nil, nil })
	if _, err := LocalCall(context.Background(), p, 999, []byte("x"), 3*time.Second); err == nil {
		t.Fatal("a call from another user was answered")
	}
	select {
	case <-called:
		t.Fatal("the handler ran")
	default:
	}
}

func TestLocalClientRefusesAServerOfAnotherUser(t *testing.T) {
	asUID(t, 1234)
	p := startLocal(t, 1234, echo)
	if _, err := LocalCall(context.Background(), p, 4321, []byte("secret"), 3*time.Second); err == nil {
		t.Fatal("a request went to a server of another user")
	}
}

func TestLocalClientSendsNothingToAServerOfAnotherUser(t *testing.T) {
	asUID(t, 1)
	p := sockPath(t)
	ln, err := ListenLocal(p, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, _ := c.Read(make([]byte, 64))
		got <- n
	}()
	_, _ = LocalCall(context.Background(), p, 2, []byte("secret"), 3*time.Second)
	if n := <-got; n != 0 {
		t.Fatalf("%d bytes were sent before the server's user was known", n)
	}
}

func TestLocalRefusalCarriesItsReason(t *testing.T) {
	asUID(t, 1234)
	p := startLocal(t, 1234, func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no: because") })
	_, err := LocalCall(context.Background(), p, 1234, []byte("x"), 3*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "because") {
		t.Fatalf("%v", err)
	}
}

func TestLocalFramesAreLimited(t *testing.T) {
	asUID(t, 1234)
	called := make(chan struct{}, 1)
	p := startLocal(t, 1234, func(context.Context, []byte) ([]byte, error) { called <- struct{}{}; return nil, nil })
	if _, err := LocalCall(context.Background(), p, 1234, make([]byte, MaxSyncFrame+1), 3*time.Second); err == nil {
		t.Fatal("a request over the limit was sent")
	}
	// a hand-made frame of a length over the limit is refused before its body is read
	c, err := dialUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(MaxSyncFrame+1))
	_, _ = c.Write(l[:])
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(make([]byte, MaxSyncFrame+1)) // and the body too: it still must not be taken
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(make([]byte, 8)); n != 0 {
		t.Fatalf("answered a frame over the limit: %d", n)
	}
	select {
	case <-called:
		t.Fatal("the handler ran")
	default:
	}
}

func TestLocalSilentPeerIsCutOff(t *testing.T) {
	asUID(t, 1234)
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	s := &LocalServer{UID: 1234, Timeout: 300 * time.Millisecond, Handle: echo}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()
	c, err := dialUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("not cut off: %v after %v", err, time.Since(start))
	}
}

func TestLocalHandlerThatIgnoresItsContextIsTimedOut(t *testing.T) {
	asUID(t, 1234)
	release := make(chan struct{})
	defer close(release)
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	s := &LocalServer{UID: 1234, HandleTimeout: 300 * time.Millisecond, ShutdownWait: 50 * time.Millisecond, Handle: func(context.Context, []byte) ([]byte, error) { <-release; return nil, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()
	_, err := LocalCall(context.Background(), p, 1234, []byte("x"), 5*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "timed out") {
		t.Fatalf("%v", err)
	}
}

func TestListenLocalMakesTheSocketWithTheModeAndReplacesAStaleOne(t *testing.T) {
	p := sockPath(t)
	ln, err := ListenLocal(p, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(p)
	if fi.Mode().Perm() != 0o660 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("mode %v", fi.Mode())
	}
	_ = ln.Close()
	stale, _ := listenUnix(p + "x")
	if ul, ok := stale.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = stale.Close()
	ln2, err := ListenLocal(p+"x", 0o660)
	if err != nil {
		t.Fatalf("a stale socket was not replaced: %v", err)
	}
	_ = ln2.Close()
}

func TestListenLocalDoesNotReplaceAFileOrFollowALink(t *testing.T) {
	p := sockPath(t)
	if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenLocal(p, 0o660); err == nil {
		t.Fatal("a regular file was replaced")
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, []byte("data")) { //nolint:gosec // a test's own file
		t.Fatal("the file was changed")
	}
	l := p + ".link"
	if err := os.Symlink("/etc/passwd", l); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenLocal(l, 0o660); err == nil {
		t.Fatal("a link was taken")
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Fatal(err)
	}
}

func TestLocalWhileAnEarlierHandlerRunsAnotherRequestIsTurnedAway(t *testing.T) {
	asUID(t, 1234)
	release := make(chan struct{})
	var started atomicCount
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	s := &LocalServer{UID: 1234, HandleTimeout: 200 * time.Millisecond, ShutdownWait: 50 * time.Millisecond, Handle: func(context.Context, []byte) ([]byte, error) {
		started.inc()
		<-release
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()
	defer close(release)
	_, err := LocalCall(context.Background(), p, 1234, []byte("a"), 5*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "not known") {
		t.Fatalf("the first call: %v", err)
	}
	_, err = LocalCall(context.Background(), p, 1234, []byte("b"), 5*time.Second)
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "busy") {
		t.Fatalf("the second call: %v", err)
	}
	if n := started.get(); n != 1 {
		t.Fatalf("%d handlers were started", n)
	}
}

type atomicCount struct {
	mu sync.Mutex
	n  int
}

func (a *atomicCount) inc() { a.mu.Lock(); a.n++; a.mu.Unlock() }
func (a *atomicCount) get() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n
}

func TestListenLocalRefusesAFolderOthersCanWriteOrALink(t *testing.T) {
	p := sockPath(t)
	dir := filepath.Dir(p)
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := ListenLocal(p, 0o660); err == nil {
		t.Fatal("a socket was made in a folder that others can write")
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	link := dir + "-link"
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(link) }()
	if _, err := ListenLocal(filepath.Join(link, "s.sock"), 0o660); err == nil {
		t.Fatal("a socket was made through a linked folder")
	}
}

func TestListenLocalDoesNotTakeASocketThatIsServing(t *testing.T) {
	p := sockPath(t)
	ln, err := ListenLocal(p, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if _, err := ListenLocal(p, 0o660); err == nil || !strings.Contains(err.Error(), "another") {
		t.Fatalf("a serving socket was taken: %v", err)
	}
}

func TestLocalServerRefusesTheOverflowUser(t *testing.T) {
	for _, uid := range []int{-1, 65534} {
		s := &LocalServer{UID: uid, Handle: echo}
		ln, _ := ListenLocal(sockPath(t), 0o660)
		if err := s.Serve(context.Background(), ln); err == nil {
			t.Errorf("uid %d was served", uid)
		}
		_ = ln.Close()
	}
}

func TestLocalAnotherRequestIsTurnedAwayAtOnceWhileOneRuns(t *testing.T) {
	asUID(t, 1234)
	release := make(chan struct{})
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	s := &LocalServer{UID: 1234, HandleTimeout: 30 * time.Second, Handle: func(context.Context, []byte) ([]byte, error) { <-release; return nil, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()
	defer close(release)
	first := make(chan error, 1)
	go func() { _, err := LocalCall(context.Background(), p, 1234, []byte("a"), 20*time.Second); first <- err }()
	time.Sleep(200 * time.Millisecond) // the first is being handled
	start := time.Now()
	_, err := LocalCall(context.Background(), p, 1234, []byte("b"), 5*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "busy") || time.Since(start) > 2*time.Second {
		t.Fatalf("the second request was queued, not turned away: %v after %v", err, time.Since(start))
	}
}

func TestLocalOnlyAFewConnectionsAreInHandAtOnce(t *testing.T) {
	asUID(t, 1234)
	p := startLocal(t, 1234, echo)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < maxLocalConns; i++ { // each says nothing and holds a place
		c, err := dialUnix(p)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	extra, err := dialUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extra.Close() }()
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("a connection over the limit was kept: %v", err)
	}
}

func TestLocalServeWaitsForARunningHandlerWhenItIsStopped(t *testing.T) {
	asUID(t, 1234)
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	started, finished := make(chan struct{}), make(chan struct{})
	s := &LocalServer{UID: 1234, ShutdownWait: 5 * time.Second, Handle: func(context.Context, []byte) ([]byte, error) {
		close(started)
		time.Sleep(400 * time.Millisecond) // a change that is being applied: it does not look at its context
		close(finished)
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	go func() { _, _ = LocalCall(context.Background(), p, 1234, []byte("x"), 5*time.Second) }()
	<-started
	cancel()
	select {
	case <-done:
		select {
		case <-finished:
		default:
			t.Fatal("Serve returned while the handler was still running")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestLocalServeDoesNotWaitForeverForAHandlerThatNeverEnds(t *testing.T) {
	asUID(t, 1234)
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var logged atomicCount
	s := &LocalServer{UID: 1234, ShutdownWait: 300 * time.Millisecond, Logf: func(string, ...any) { logged.inc() }, Handle: func(context.Context, []byte) ([]byte, error) {
		close(started)
		<-release
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	go func() { _, _ = LocalCall(context.Background(), p, 1234, []byte("x"), 5*time.Second) }()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve waited for a handler that does not end")
	}
	if logged.get() == 0 {
		t.Error("it did not say that it left a handler running")
	}
}

func TestLocalARequestThatComesAfterTheStopIsNotHandled(t *testing.T) {
	asUID(t, 1234)
	p := sockPath(t)
	ln, _ := ListenLocal(p, 0o660)
	var started atomicCount
	s := &LocalServer{UID: 1234, ShutdownWait: time.Second, Handle: func(context.Context, []byte) ([]byte, error) { started.inc(); return nil, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	// the connection is made and its request is in hand when the stop comes: the handler is not started for it
	c, err := dialUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	cancel()
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_ = writePlain(c, []byte("x"))
	<-done
	if started.get() != 0 {
		t.Fatal("a handler was started after the stop")
	}
}
