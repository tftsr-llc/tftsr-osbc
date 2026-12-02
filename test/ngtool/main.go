// SPDX-License-Identifier: AGPL-3.0-only

// Command ngtool sends one command to the media relay's ng socket and prints the answer as JSON: the test tool of the relay reaper
// (internal/relay/relay_integration_test.go).
//
//	ngtool 127.0.0.1:22222 command=list limit:=10
//	ngtool tcp:127.0.0.1:22222 command=list limit:=10000
//	ngtool 127.0.0.1:22222 command=offer call-id=abcd from-tag=ft sdp=@file
//
// key=value is a string, key:=N an integer, key=@FILE a string read from a file.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: ngtool ADDR key=value... key:=N...")
		os.Exit(2)
	}
	cmd := map[string]any{}
	for _, a := range os.Args[2:] {
		if k, v, ok := strings.Cut(a, ":="); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			cmd[k] = n
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			os.Exit(2)
		}
		if f, isFile := strings.CutPrefix(v, "@"); isFile {
			b, err := os.ReadFile(f) //nolint:gosec // a test tool
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			v = string(b)
		}
		cmd[k] = v
	}
	addr, tcp := strings.CutPrefix(os.Args[1], "tcp:") // "tcp:127.0.0.1:22222" speaks to the relay's TCP control port
	ans, err := (&relay.Client{Addr: addr, TCP: tcp}).Do(context.Background(), cmd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out, _ := json.Marshal(ans)
	fmt.Println(string(out))
}
