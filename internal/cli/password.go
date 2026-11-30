// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// ReadPassword asks for a password on the terminal f without showing it: the prompt goes to w, and the line break the user typed is written
// back, as echo would have. If the process is stopped by a signal while it waits (Ctrl-C, hang-up, termination), the terminal is put back
// before the signal takes its course: no shell is left that does not show what is typed.
func ReadPassword(f *os.File, w io.Writer, prompt string) (string, error) {
	restore, err := echoOff(f)
	if err != nil {
		return "", err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	done := make(chan struct{})
	go func() {
		select {
		case s := <-sig:
			restore()
			_, _ = fmt.Fprintln(w)
			signal.Reset(s.(syscall.Signal))
			_ = syscall.Kill(os.Getpid(), s.(syscall.Signal)) // now with the default action
		case <-done:
		}
	}()
	defer func() {
		close(done)
		signal.Stop(sig)
		restore()
		_, _ = fmt.Fprintln(w)
	}()
	_, _ = fmt.Fprint(w, prompt)
	line, err := ReadLine(bufio.NewReader(f))
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}
	return line, nil
}

// ReadTokenFile reads an API token from a file only its owner can read.
func ReadTokenFile(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the user's own path
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("%s must be a regular file of yours that others cannot read (mode 0600)", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return "", errors.New("the token file cannot be read or is too large")
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("the token file must hold one token")
	}
	return t, nil
}
