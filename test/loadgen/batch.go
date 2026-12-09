// SPDX-License-Identifier: AGPL-3.0-only

package main

// A batcher carries the audio of many streams with few system calls (Linux: batch_linux.go). Without one, every stream
// sends on and reads from its own socket. The streams keep their sockets either way, which holds their ports.
type batcher interface {
	// adopt takes over the receiving for a stream.
	adopt(s *stream) error
	// release hands the stream all that has arrived for it, then forgets it.
	release(s *stream)
	// sender is the way out for the i-th sending goroutine.
	sender(i int) slotSender
	// drops is how many datagrams the capture has lost since it was opened, for want of buffer.
	drops() uint64
	// behind is how many streams were released before all that had arrived could be handed to them.
	behind() uint64
	close()
}

type slotSender interface {
	// send writes the next packet of every stream that is not stopped and returns those, in the place of slot.
	send(slot []*stream) []*stream
}
