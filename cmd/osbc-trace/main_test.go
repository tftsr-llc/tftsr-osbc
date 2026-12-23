// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

func TestTheProgramServesItsSocketAndEnds(t *testing.T) {
	rpc = func(string, ...any) ([]any, error) { return nil, errors.New("no signalling service") }
	dir, err := os.MkdirTemp("/tmp", "ot")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "t.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- realMain(ctx, []string{"run", "-sock", sock}, &bytes.Buffer{}) }()
	c := trace.NewClient(sock)
	for range 100 {
		if _, err = c.State(ctx); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(sock); err != nil || st.Mode().Perm() != 0o660 {
		t.Errorf("the socket: %v %v", st.Mode(), err)
	}
	if err := c.Start(ctx, trace.Filter{Kind: trace.KindNumber, Value: "911", Minutes: 1}); err == nil {
		t.Error("a trace with no signalling service")
	}
	cancel()
	if rc := <-done; rc != 0 {
		t.Errorf("ended with %d", rc)
	}
}

func TestAWrongArgumentIsRefused(t *testing.T) {
	for _, a := range [][]string{{"-sock", "t.sock"}, {"run", "more"}, {"-nothing"}} {
		if rc := realMain(context.Background(), a, &bytes.Buffer{}); rc != 2 {
			t.Errorf("%v: %d", a, rc)
		}
	}
}
