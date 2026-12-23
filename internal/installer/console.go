// SPDX-License-Identifier: AGPL-3.0-only

// Package installer is the guided installation of an SBC from the ISO (docs/INSTALL.md): the questions the operator answers on the console, the first
// configuration made of the answers, and what is written on the new system. It changes nothing on a machine before the operator has seen the summary, typed
// the word and the name of the disk that is erased.
package installer

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ErrCancelled says that the operator chose not to install: nothing was changed.
var ErrCancelled = errors.New("the installation was cancelled: nothing was changed")

const maxLine = 4096

// Console asks questions line by line: it works on a screen and on a serial line alike, with no cursor movement.
type Console struct {
	in  *bufio.Reader
	out io.Writer
	// EchoOff turns the echo of the terminal off and returns what turns it on again, for a password. Nil: the input is not a terminal.
	EchoOff func() (restore func(), err error)
}

// NewConsole reads the answers from in and writes the questions to out.
func NewConsole(in io.Reader, out io.Writer) *Console {
	return &Console{in: bufio.NewReaderSize(in, maxLine), out: out}
}

// Say writes a line.
func (c *Console) Say(format string, a ...any) { _, _ = fmt.Fprintf(c.out, format+"\n", a...) }

// line reads one answer. The end of the input is an error: an answer that was not finished is not one.
func (c *Console) line() (string, error) {
	b, err := c.in.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = c.in.ReadSlice('\n')
		}
		if err != nil {
			return "", err
		}
		return "\x00", nil // too long: no check takes it
	}
	if err != nil {
		return "", errors.New("the input ended before the questions did: nothing was changed")
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// ask repeats a question until check takes the answer.
func ask[T any](c *Console, question string, check func(string) (T, error)) (T, error) {
	for {
		_, _ = fmt.Fprintf(c.out, "%s: ", question)
		s, err := c.line()
		if err != nil {
			var zero T
			return zero, err
		}
		v, err := check(strings.TrimSpace(s))
		if err == nil {
			return v, nil
		}
		c.Say("  %s", clean(err.Error()))
	}
}

func (c *Console) yes(question string) (bool, error) {
	return ask(c, question+" (y/n)", func(s string) (bool, error) {
		switch strings.ToLower(s) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		return false, errors.New("answer y or n")
	})
}

// secret reads a password without showing it, and only as typed: spaces count.
func (c *Console) secret(question string) (string, error) {
	_, _ = fmt.Fprintf(c.out, "%s: ", question)
	if c.EchoOff != nil {
		restore, err := c.EchoOff()
		if err != nil {
			return "", errors.New("the terminal would show the password")
		}
		defer func() { restore(); c.Say("") }()
	}
	return c.line()
}

// number is a choice from a list of n, counted from 1.
func number(s string, n int) (int, error) {
	i, err := strconv.Atoi(s)
	if err != nil || i < 1 || i > n {
		return 0, fmt.Errorf("choose a number from 1 to %d", n)
	}
	return i - 1, nil
}

// clean makes a text from a device or an error safe for the terminal: printable ASCII only, and not long.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 300 {
			break
		}
		if r < ' ' || r > '~' {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
