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
	attempts := flag.Int("attempts", 3, "how many times a connection that failed on the way is made again before it counts as failed")
	flag.Parse()
	fmt.Println(run(*addr, *workers, *total, *mode, *attempts, 30*time.Second))
}

// result is what a storm did. first is the reason of the first connection that failed for good.
type result struct {
	sent, failed int64
	first        string
}

// String is the line the tests read: it ends with the counts, and the first reason comes before them.
func (r result) String() string {
	line := fmt.Sprintf("sent=%d failed=%d", r.sent, r.failed)
	if r.first != "" {
		line = "first error: " + r.first + "; " + line
	}
	return line
}

// run makes total connections, workers at a time. A relay on a loaded host (the suite runs next to others) can take a connection and drop it, or
// answer late: what is tested is the relay's close of each connection, so a connection that fails on the way is made again, up to attempts times, and
// counts as failed only when it fails every time.
func run(addr string, workers, total int, mode string, attempts int, timeout time.Duration) result {
	var next, sent, failed atomic.Int64
	var first atomic.Value
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1)
				if i > int64(total) {
					return
				}
				var err error
				for range max(attempts, 1) {
					if err = ping(addr, i, mode, timeout); err == nil {
						break
					}
				}
				if err != nil {
					failed.Add(1)
					first.CompareAndSwap(nil, err.Error())
					continue
				}
				sent.Add(1)
			}
		}()
	}
	wg.Wait()
	r := result{sent: sent.Load(), failed: failed.Load()}
	if s, ok := first.Load().(string); ok {
		r.first = s
	}
	return r
}

// ping sends one ping on a connection of its own. How it hangs up alternates, because the relay is told of the end in different ways: after the answer
// (as a well-behaved client), at once (the answer then meets a closed socket, which resets the connection) and with a reset.
func ping(addr string, i int64, mode string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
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
