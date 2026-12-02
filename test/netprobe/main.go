// SPDX-License-Identifier: AGPL-3.0-only

// Command netprobe is the test tool of the firewall scan (internal/render/firewall_integration_test.go): it listens on ports and probes them from
// another container, so that what a link lets through is seen from outside, as an attacker sees it.
//
//	netprobe listen tcp:22 udp:5060 ...       answers on every address until it is killed
//	netprobe probe ADDR tcp:22 udp:5060 ...   prints "ADDR proto:port open" or "... filtered", one line each, in the order given
//
// A TCP port is open when a connection is made, a UDP port when the "pong" comes back to a "ping". Anything else in a second is filtered.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wait = 1500 * time.Millisecond

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: netprobe listen proto:port... | probe ADDR proto:port...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "listen":
		listen(os.Args[2:])
	case "probe":
		probe(os.Args[2], os.Args[3:])
	default:
		os.Exit(2)
	}
}

func split(s string) (string, int) {
	p, n, ok := strings.Cut(s, ":")
	port, err := strconv.Atoi(n)
	if !ok || err != nil || (p != "tcp" && p != "udp") || port < 1 || port > 65535 {
		fmt.Fprintln(os.Stderr, "bad port", s)
		os.Exit(2)
	}
	return p, port
}

func listen(specs []string) {
	var lc net.ListenConfig
	for _, s := range specs {
		p, port := split(s)
		addr := ":" + strconv.Itoa(port)
		if p == "tcp" {
			l, err := lc.Listen(context.Background(), "tcp", addr)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}()
			continue
		}
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		go func() {
			buf := make([]byte, 64)
			for {
				_, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo([]byte("pong"), from)
			}
		}()
	}
	fmt.Println("listening")
	select {}
}

func probe(addr string, specs []string) {
	res := make([]string, len(specs))
	var wg sync.WaitGroup
	for i, s := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, port := split(s)
			target := net.JoinHostPort(addr, strconv.Itoa(port))
			state := "filtered"
			var d net.Dialer
			d.Timeout = wait
			if p == "tcp" {
				if c, err := d.DialContext(context.Background(), "tcp", target); err == nil {
					_ = c.Close()
					state = "open"
				} else if strings.Contains(err.Error(), "refused") {
					state = "closed"
				}
			} else if c, err := d.DialContext(context.Background(), "udp", target); err == nil {
				_ = c.SetDeadline(time.Now().Add(wait))
				buf := make([]byte, 16)
				if _, err := c.Write([]byte("ping")); err == nil {
					if n, err := c.Read(buf); err == nil && string(buf[:n]) == "pong" {
						state = "open"
					}
				}
				_ = c.Close()
			}
			res[i] = fmt.Sprintf("%s %s %s", addr, s, state)
		}()
	}
	wg.Wait()
	for _, r := range res {
		fmt.Println(r)
	}
}
