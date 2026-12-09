// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// fakeQueue plays the kernel: each call takes the next answer and sends that many packets, or fails.
type fakeQueue struct {
	answers []any // int: packets sent; syscall.Errno: the error
	log     []string
}

func (q *fakeQueue) submit(from int) (int, syscall.Errno) {
	a := q.answers[0]
	q.answers = q.answers[1:]
	q.log = append(q.log, fmt.Sprintf("submit %d", from))
	if e, ok := a.(syscall.Errno); ok {
		return 0, e
	}
	return a.(int), 0
}

func (q *fakeQueue) sent(i int) { q.log = append(q.log, fmt.Sprintf("sent %d", i)) }
func (q *fakeQueue) retrying(i int, e syscall.Errno) {
	q.log = append(q.log, fmt.Sprintf("retry %d %d", i, e))
}
func (q *fakeQueue) failed(i int, e syscall.Errno) {
	q.log = append(q.log, fmt.Sprintf("failed %d %d", i, e))
}

func TestDeliver(t *testing.T) {
	perm, bufs := fmt.Sprint(int(syscall.EPERM)), fmt.Sprint(int(syscall.ENOBUFS))
	again := fmt.Sprint(int(syscall.EAGAIN))
	for name, c := range map[string]struct {
		count   int
		answers []any
		want    []string
	}{
		"all at once": {2, []any{2}, []string{"submit 0", "sent 0", "sent 1"}},
		"in parts":    {2, []any{1, 1}, []string{"submit 0", "sent 0", "submit 1", "sent 1"}},
		"interrupted": {1, []any{syscall.EINTR, 1}, []string{"submit 0", "submit 0", "sent 0"}},
		"refused once, as by a conntrack clash": {2, []any{syscall.EPERM, 2},
			[]string{"submit 0", "retry 0 " + perm, "submit 0", "sent 0", "sent 1"}},
		"refused twice is a failure, and the rest still go": {2, []any{syscall.EPERM, syscall.EPERM, 1},
			[]string{"submit 0", "retry 0 " + perm, "submit 0", "failed 0 " + perm, "submit 1", "sent 1"}},
		"every packet has its own retry": {2, []any{syscall.ENOBUFS, 1, syscall.ENOBUFS, 1},
			[]string{"submit 0", "retry 0 " + bufs, "submit 0", "sent 0", "submit 1", "retry 1 " + bufs, "submit 1", "sent 1"}},
		"blocked for the whole send timeout is not retried": {1, []any{syscall.EAGAIN},
			[]string{"submit 0", "failed 0 " + again}},
		"nothing sent without an error": {1, []any{0}, []string{"submit 0", "failed 0 0"}},
	} {
		q := &fakeQueue{answers: c.answers}
		sendQueued(q, c.count)
		if !slices.Equal(q.log, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, q.log, c.want)
		}
	}
}

func TestSocketSendRetriesAndRecordsTheCause(t *testing.T) {
	s, err := openStream(netip.MustParseAddr("127.0.0.1"), 1)
	if err != nil {
		t.Fatal(err)
	}
	s.setDestination(netip.MustParseAddrPort("127.0.0.1:9"))
	refused := func(e syscall.Errno) error {
		return &net.OpError{Op: "write", Err: os.NewSyscallError("sendto", e)}
	}
	var seen [][]byte
	script := func(errs ...error) func([]byte, netip.AddrPort) (int, error) {
		return func(p []byte, _ netip.AddrPort) (int, error) {
			seen = append(seen, bytes.Clone(p))
			err := errs[0]
			errs = errs[1:]
			return len(p), err
		}
	}
	s.sendWith(script(refused(syscall.EPERM), nil))
	if len(seen) != 2 || !bytes.Equal(seen[0], seen[1]) {
		t.Fatalf("a retry sends the same packet again: %x", seen)
	}
	s.sendWith(script(refused(syscall.EPERM), refused(syscall.EPERM)))
	s.sendWith(script(refused(syscall.ENETUNREACH)))
	s.sendWith(script(errors.New("odd")))
	got := s.close()
	causes := map[string]uint64{syscall.EPERM.Error(): 1, syscall.ENETUNREACH.Error(): 1, "other": 1}
	if got.sent != 1 || got.sendErrors != 3 || !maps.Equal(got.causes, causes) ||
		!maps.Equal(got.retries, map[string]uint64{syscall.EPERM.Error(): 2}) {
		t.Fatalf("%+v", got)
	}
}

func TestReportSendErrorCauses(t *testing.T) {
	s := &stats{}
	one := streamStats{sendErrors: 2, causes: map[string]uint64{"operation not permitted": 2}, retries: map[string]uint64{"no buffer space available": 1}}
	s.media(one, false)
	s.media(one, false)
	s.media(streamStats{sendErrors: 1, causes: map[string]uint64{"network is unreachable": 1}}, false)
	r := s.report()
	if r.RTP.SendErrors != 5 || r.RTP.SendErrorCauses["operation not permitted"] != 4 || r.RTP.SendErrorCauses["network is unreachable"] != 1 ||
		r.RTP.SendRetries["no buffer space available"] != 2 {
		t.Fatalf("%+v", r.RTP)
	}
	var text bytes.Buffer
	r.WriteText(&text)
	for _, want := range []string{"network is unreachable: 1, operation not permitted: 4", "no buffer space available: 2"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("no %q in:\n%s", want, &text)
		}
	}
	var clean bytes.Buffer
	(&stats{}).report().WriteText(&clean)
	if strings.Contains(clean.String(), "send causes") || strings.Contains(clean.String(), "sends retried") {
		t.Errorf("nothing to say, yet:\n%s", &clean)
	}
}
