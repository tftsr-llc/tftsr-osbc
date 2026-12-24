// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux || darwin

// Package ptytest runs a program of a test on a real terminal (a pty). Only tests use it.
package ptytest

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// patience is how long a test waits for what has to come: a loaded machine takes long for little.
const patience = time.Minute

// Terminal is the other side of the terminal of a program: what a person, a paste or sshd does.
type Terminal struct {
	t      testing.TB
	keys   *os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	screen bytes.Buffer
	ended  chan struct{}
	read   chan struct{}
	err    error
}

// Start runs the program with a terminal of its own as its input, output and errors.
func Start(t testing.TB, cmd *exec.Cmd) *Terminal {
	t.Helper()
	keys, tty, err := open()
	if err != nil {
		t.Fatalf("no terminal here: %v", err) // no skip: without these tests nobody would know that they do not run
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &Terminal{t: t, keys: keys, cmd: cmd, ended: make(chan struct{}), read: make(chan struct{})}
	go func() {
		defer close(p.read)
		b := make([]byte, 4096)
		for {
			n, err := keys.Read(b)
			p.mu.Lock()
			p.screen.Write(b[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	go func() { p.err = cmd.Wait(); close(p.ended) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGCONT)
		_ = cmd.Process.Kill()
		<-p.ended
		_ = tty.Close() // ours was open until now, so that the settings of the terminal can still be read
		<-p.read
		_ = keys.Close()
		if t.Failed() {
			t.Logf("the screen: %q", p.Screen())
		}
	})
	return p
}

// Send writes to the terminal in one piece, as a paste or a packet of the network comes. A line ends with \r, the key Enter.
func (p *Terminal) Send(s string) {
	p.t.Helper()
	if _, err := p.keys.WriteString(s); err != nil {
		p.t.Fatal(err)
	}
}

// Type writes one key after the other, as a person does.
func (p *Terminal) Type(s string) {
	p.t.Helper()
	for _, k := range s {
		p.Send(string(k))
		time.Sleep(150 * time.Millisecond)
	}
}

// Screen is all that was shown.
func (p *Terminal) Screen() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.screen.String()
}

// Shows waits until s is on the screen for the n-th time.
func (p *Terminal) Shows(s string, n int) {
	p.t.Helper()
	p.Until("the screen shows "+s, func() bool { return strings.Count(p.Screen(), s) >= n })
}

// Until waits for what has to come.
func (p *Terminal) Until(what string, is func() bool) {
	p.t.Helper()
	for end := time.Now().Add(patience); !is(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			p.t.Fatalf("it does not come: %s", what)
		}
	}
}

// Stop lets the program stand still, as on a machine that is paused, for as long as d, and does the rest meanwhile.
func (p *Terminal) Stop(d time.Duration, meanwhile func()) {
	p.t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		p.t.Fatal(err)
	}
	time.Sleep(d / 2)
	if meanwhile != nil {
		meanwhile()
	}
	time.Sleep(d / 2)
	if err := p.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		p.t.Fatal(err)
	}
}

// Ended waits for the end of the program.
func (p *Terminal) Ended() error {
	p.t.Helper()
	select {
	case <-p.ended:
	case <-time.After(patience):
		p.t.Fatal("the program does not end")
	}
	return p.err
}

// Cooked says whether the terminal gives whole lines and shows what is typed, as before the program.
func (p *Terminal) Cooked() bool {
	p.t.Helper()
	m, err := lflag(p.keys)
	if err != nil {
		p.t.Fatal(err)
	}
	return m&(syscall.ICANON|syscall.ECHO|syscall.ISIG) == syscall.ICANON|syscall.ECHO|syscall.ISIG
}
