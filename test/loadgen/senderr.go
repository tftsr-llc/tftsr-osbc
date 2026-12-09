// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"syscall"
)

// sendQueue is a batch of packets of which one system call may send only a part.
type sendQueue interface {
	submit(from int) (int, syscall.Errno) // sends those from "from" on: how many went, or why none did
	sent(i int)
	retrying(i int, errno syscall.Errno)
	failed(i int, errno syscall.Errno)
}

// retryable errors say that the packet was dropped before it left, for a reason that is likely gone at once.
//
// EPERM: when both ends of a flow send their first packet at the same moment, connection tracking with NAT on the host
// (as Docker and Kubernetes set up) cannot merge the two new entries and drops one packet; the next one finds the
// entry. A firewall rule says EPERM too, and then says it again. EAGAIN is not here: it means the send blocked for the
// whole of its timeout, and trying again would hold up the packets of the other calls.
func retryable(errno syscall.Errno) bool { return errno == syscall.EPERM || errno == syscall.ENOBUFS }

// sendQueued sends count packets, trying each that is refused with a retryable error once more, and says of each
// whether it went.
//
// A sendmmsg that sends some packets and then fails reports only the number sent. The next call starts at the one that
// failed, so that one has had another try that nobody counts; only a refusal of the first packet of a call is seen.
func sendQueued(q sendQueue, count int) {
	again := false // the packet at the head is on its second try
	for done := 0; done < count; {
		n, errno := q.submit(done)
		switch {
		case errno == syscall.EINTR:
		case errno == 0 && n > 0:
			for range n {
				q.sent(done)
				done++
			}
			again = false
		case retryable(errno) && !again:
			q.retrying(done, errno)
			again = true
		default:
			q.failed(done, errno)
			done++
			again = false
		}
	}
}

// causeOf names a system error for the report.
func causeOf(errno syscall.Errno) string {
	if errno == 0 {
		return "nothing sent, no error"
	}
	return errno.Error()
}

// errnoOf is the system error inside err, if there is one.
func errnoOf(err error) (syscall.Errno, bool) {
	var errno syscall.Errno
	ok := errors.As(err, &errno)
	return errno, ok
}

// count adds to a map that is made only when there is something to count.
func count(m *map[string]uint64, key string) {
	if *m == nil {
		*m = map[string]uint64{}
	}
	(*m)[key]++
}
