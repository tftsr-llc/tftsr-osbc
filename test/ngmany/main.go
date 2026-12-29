// SPDX-License-Identifier: AGPL-3.0-only

// Command ngmany makes sessions at the media relay, as many as it is told: the load of the integration tests for what a program of ours asks a busy relay.
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

const (
	workers = 4
	sdp     = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 45000 RTP/AVP 0\r\n"
)

func main() {
	n, err := strconv.Atoi(os.Args[len(os.Args)-1])
	if err != nil {
		fmt.Println("usage: ngmany <number of sessions>")
		os.Exit(2)
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := range workers {
		wg.Go(func() {
			c := &relay.Client{Addr: "127.0.0.1:22222", TCP: true, Timeout: 20 * time.Second}
			defer func() { _ = c.Close() }()
			for i := w; i < n; i += workers {
				id := fmt.Sprintf("many-%d-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@pbx.example.com", i)
				if _, err := c.Do(context.Background(), map[string]any{"command": "offer", "call-id": id, "from-tag": "a", "sdp": sdp}); err != nil {
					errs <- fmt.Errorf("session %d: %w", i, err)
					return
				}
			}
		})
	}
	wg.Wait()
	select {
	case err := <-errs:
		fmt.Println(err)
		os.Exit(1)
	default:
	}
}
