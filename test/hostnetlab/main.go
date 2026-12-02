// SPDX-License-Identifier: AGPL-3.0-only

// Command hostnetlab is the test tool of the host network live test (internal/hostnet/lab_integration_test.go). It drives the real Manager against
// the real NetworkManager of a container, with one difference: there is no systemd in the container, so the commands that arm and stop the revert
// timer are written to a file instead of run, and the test plays the timer by running a revert itself.
//
//	hostnetlab -state DIR apply MODEL.json TAG     prints the pending tag, or nothing when the host already had this network
//	hostnetlab -state DIR confirm TAG
//	hostnetlab -state DIR revert [-boot]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
)

func main() {
	state := flag.String("state", "/var/lib/osbc-hostnet", "state directory")
	boot := flag.Bool("boot", false, "revert: files only")
	flag.Parse()
	m := hostnet.NewManager("/", *state)
	m.FilesOnly = *boot
	real := m.Run
	m.Run = func(ctx context.Context, argv []string) error {
		if argv[0] == "systemd-run" || argv[0] == "systemctl" {
			f, err := os.OpenFile("/tmp/hostnetlab.cmds", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err == nil {
				_, _ = fmt.Fprintln(f, strings.Join(argv, " "))
				_ = f.Close()
			}
			return nil
		}
		return real(ctx, argv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := flag.Args()
	if len(args) == 0 {
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "apply":
		var links []config.Interface
		b, rerr := os.ReadFile(args[1]) //nolint:gosec // a test tool
		if rerr != nil {
			fmt.Fprintln(os.Stderr, rerr)
			os.Exit(1)
		}
		if err = json.Unmarshal(b, &links); err == nil {
			var p hostnet.Pending
			if p, err = m.Apply(ctx, links, args[2]); err == nil {
				fmt.Println("pending:" + p.Tag)
			}
		}
	case "confirm":
		err = m.Confirm(ctx, args[1])
	case "revert":
		err = m.Revert(ctx)
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
