// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package ha

import (
	"context"
	"os"
	"testing"
	"time"
)

// the real credentials of the kernel: this process is both ends
func TestLocalWithTheKernelsCredentials(t *testing.T) {
	uid := os.Geteuid()
	p := startLocal(t, uid, echo)
	out, err := LocalCall(context.Background(), p, uid, []byte("hi"), 5*time.Second)
	if err != nil || string(out) != "re:hi" {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := LocalCall(context.Background(), p, uid+1, []byte("x"), 3*time.Second); err == nil {
		t.Fatal("a server of another user was trusted")
	}
	p2 := startLocal(t, uid+1, echo) // a server that serves another user: this process is refused
	if _, err := LocalCall(context.Background(), p2, uid, []byte("x"), 3*time.Second); err == nil {
		t.Fatal("this process was served by a server for another user")
	}
}
