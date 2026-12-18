// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

func TestTheHelperServesOnItsSocketWithTheModeItWasGiven(t *testing.T) {
	dir, _ := os.MkdirTemp("", "od")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "lookup.sock")
	rpc = func(string, ...any) ([]any, error) { return []any{}, nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"-socket", sock}, &out, &errb) }()
	var c net.Conn
	var err error
	for i := 0; i < 100; i++ {
		c, err = (&net.Dialer{}).DialContext(context.Background(), "unix", sock)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("no socket: %v %s", err, errb.String())
	}
	_ = c.Close()
	fi, err := os.Stat(sock)
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("mode %v %v", fi.Mode().Perm(), err)
	}
	cancel()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("exit %d: %s", rc, errb.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not stop")
	}
}

func TestTheHelperRefusesWhatItIsNotTold(t *testing.T) {
	for _, args := range [][]string{{}, {"-socket", "relative/path"}, {"-socket", "/tmp/x", "extra"}, {"-bogus"}} {
		var out, errb bytes.Buffer
		if rc := realMain(context.Background(), args, &out, &errb); rc != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, rc, strings.TrimSpace(errb.String()))
		}
	}
}

var _ binrpc.RPC = rpc
