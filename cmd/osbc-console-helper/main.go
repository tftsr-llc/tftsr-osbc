// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-console-helper is the root side of the console of the SBC (docs/CONSOLE.md, internal/console/host). systemd starts one for each connection to the socket of the
// console. The other forms are the parts of it that run without rights, as the user of a service, and the one that writes the keys for sshd.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/console/host"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/nettool"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stdout, err)
		os.Exit(1)
	}
}

var errUsage = errors.New("osbc-console-helper is a part of the console and is not started by hand")

func run(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	root := os.Geteuid() == 0
	switch {
	case len(args) == 0 && root:
		return serve(ctx)
	case len(args) == 1 && args[0] == "sync-keys" && root:
		return host.NewEnv().SyncKeys()
	case len(args) == 1 && args[0] == "clean" && root: // by its timer
		return host.NewEnv().Clean()
	case len(args) == 1 && args[0] == "waits" && root: // by its timer
		return host.NewEnv().Waits(ctx, os.Stdout)
	case len(args) == 2 && args[0] == "waits" && args[1] == "boot" && root: // by its unit, before the services
		return host.NewEnv().WaitsBoot(ctx)
	case len(args) == 1 && args[0] == "lockdown" && root: // by osbc-settle
		return host.NewEnv().StartLockdown(ctx, os.Stdout)
	case len(args) == 2 && args[0] == "lockdown" && args[1] == "now" && root: // by its unit
		return host.NewEnv().Lockdown(ctx, false, os.Stdout)
	case len(args) == 2 && args[0] == "lockdown" && args[1] == "image" && root: // by the build of the appliance
		return host.NewEnv().Lockdown(ctx, true, os.Stdout)
	case len(args) == 1 && args[0] == "seed" && root:
		nics, err := installer.FindNICs()
		if err != nil {
			return err
		}
		return host.NewEnv().Seed(ctx, nics, os.Stdout)
	case len(args) == 1 && args[0] == "net" && !root:
		q, err := nettool.Read(os.Stdin)
		if err != nil {
			return err
		}
		var file io.Writer
		if q.Save {
			file = os.NewFile(3, "capture")
		}
		err = nettool.Run(ctx, q, os.Stdout, file)
		if ctx.Err() != nil {
			return nil //nolint:nilerr // the operator ended it
		}
		return err
	case len(args) == 2 && args[0] == "as-api" && !root:
		return host.AsAPI(ctx, args[1], "", os.Stdout)
	case len(args) == 3 && args[0] == "as-api" && (args[1] == "switchover" || args[1] == "upgrade-apply") && !root: // with the phrase that a person typed
		return host.AsAPI(ctx, args[1], args[2], os.Stdout)
	case len(args) == 2 && args[0] == "as-ha" && !root:
		return host.AsHA("/etc/osbc-ha", args[1], os.Stdin, os.Stdout)
	}
	return errUsage
}

// serve answers the connection that systemd gave as the input.
func serve(ctx context.Context) error {
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		return errUsage
	}
	_ = os.Stdin.Close()
	defer func() { _ = c.Close() }()
	u, ok := c.(*net.UnixConn)
	if !ok {
		return errUsage
	}
	uid, session, err := host.Peer(u)
	if err != nil {
		return err
	}
	env := host.NewEnv()
	env.Session = session
	// what goes wrong here is for the journal: the output of the unit is no answer
	if err := env.Serve(ctx, u, uid); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "osbc-console:", err)
	}
	return nil
}
