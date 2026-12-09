// SPDX-License-Identifier: AGPL-3.0-only

// Command ngstorm opens many short TCP connections to the relay's ng control port, several at a time, sends one ping on each and hangs up. It is the
// load of the integration test for the relay's double close of a control connection (no call is made).
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:22222", "the relay's TCP control port")
	workers := flag.Int("workers", 32, "connections at the same time")
	total := flag.Int("n", 20000, "connections in all")
	mode := flag.String("hangup", "mixed", "how a connection ends: answered (after the answer), early (at once), reset, or mixed")
	flag.Parse()

	var next, sent, failed atomic.Int64
	var wg sync.WaitGroup
	for range *workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1)
				if i > int64(*total) {
					return
				}
				if err := ping(*addr, i, *mode); err != nil {
					failed.Add(1)
					continue
				}
				sent.Add(1)
			}
		}()
	}
	wg.Wait()
	fmt.Printf("sent=%d failed=%d\n", sent.Load(), failed.Load())
}

// ping sends one ping on a connection of its own. How it hangs up alternates, because the relay is told of the end in different ways: after the answer
// (as a well-behaved client), at once (the answer then meets a closed socket, which resets the connection) and with a reset.
func ping(addr string, i int64, mode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := "storm" + strconv.FormatInt(i, 10) + " d7:command4:pinge"
	if _, err := conn.Write([]byte(msg)); err != nil {
		return err
	}
	if mode == "mixed" {
		mode = [...]string{"answered", "early", "reset"}[i%3]
	}
	switch mode {
	case "answered":
		_, err = conn.Read(make([]byte, 256))
	case "reset":
		if tc, ok := conn.(*net.TCPConn); ok {
			err = tc.SetLinger(0)
		}
	}
	return err
}
