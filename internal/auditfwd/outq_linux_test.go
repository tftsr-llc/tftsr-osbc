// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package auditfwd

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestTheKernelQueueOfAConnectionCanBeAskedAndEmptiesWhenThePeerAcknowledges(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		got <- c
	}()
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	srv := <-got
	defer func() { _ = srv.Close() }()
	if _, ok := unsent(c); !ok {
		t.Fatal("the queue of a TCP connection cannot be asked on Linux")
	}
	if _, err := c.Write(make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if n, _ := unsent(c); n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n, _ := unsent(c); n != 0 {
		t.Errorf("%d bytes are still queued although the peer is alive and acknowledges", n)
	}
	_, _ = io.CopyN(io.Discard, srv, 1000)
	if _, ok := unsent(nil); ok {
		t.Error("a nil connection answered")
	}
}
