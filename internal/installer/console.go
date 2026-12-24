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
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cli"
)

// ErrCancelled says that the operator chose not to install.
var ErrCancelled = errors.New("the installation was cancelled")

const maxLine = 4096

// Console asks questions line by line: it works on a screen and on a serial line alike, with no cursor movement.
type Console struct {
	in  *bufio.Reader
	out io.Writer
	// EchoOff turns the echo of the terminal off and returns what turns it on again, for a password. Nil: the input is not a terminal.
	EchoOff func() (restore func(), err error)
	// Quiet finds what comes from the terminal and is no answer. nil: the input is not a terminal, and every line of it is an answer.
	Quiet *cli.Quiet
	begun bool          // an installation has begun to write a disk, whatever became of it
	calm  time.Duration // how soon behind a question an empty line is no answer (cli.Calm)
}

// NewConsole reads the answers from in and writes the questions to out.
func NewConsole(in io.Reader, out io.Writer) *Console {
	return &Console{in: bufio.NewReaderSize(in, maxLine), out: out, calm: cli.Calm}
}

// AtTerminal says that the answers come from the terminal f.
func (c *Console) AtTerminal(f *os.File) {
	c.EchoOff = func() (func(), error) { return cli.TakeTerminal(func() (func(), error) { return cli.EchoOff(f) }) }
	c.Quiet = cli.WatchTerminal(f, c.in)
}

// unchanged is s, which says that nothing was changed, as long as that is true.
func (c *Console) unchanged(s string) string {
	if c.begun {
		return ""
	}
	return ": " + s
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
		return "", errors.New("the input ended before the questions did") // and no word about what was changed: some questions come when the disk is written
	}
	return strings.TrimLeft(strings.TrimRight(string(b), "\r\n"), "\x00"), nil // some terminals send CR NUL for Enter, and the NUL is there with the next line
}

// answer asks a question and reads the line that answers it.
//
// What came before the question is no answer to it: the rest of a text that was pasted, or the second byte of an Enter (some terminals send CR LF). When that byte comes later than
// this looks it is an empty line right behind the question, and the question is asked again: an empty answer has a meaning at some of them.
func (c *Console) answer(question string, hidden bool) (string, error) {
	for told := false; ; {
		if c.Quiet != nil {
			some, endless := c.Quiet.Settle(cli.AnswerCalm, c.calm, cli.LongPaste)
			if endless {
				return "", errors.New("the input does not end")
			}
			if some {
				c.Say("  (what was typed or pasted before this question does not count)")
			}
		}
		s, early, err := c.one(question, hidden)
		if err != nil || s != "" || !early {
			return s, err
		}
		if !told {
			c.Say("  (an empty line came at once: press Enter again to leave it empty)")
			told = true
		}
	}
}

func (c *Console) one(question string, hidden bool) (s string, early bool, err error) {
	if hidden && c.EchoOff != nil {
		restore, err := c.EchoOff()
		if err != nil {
			return "", false, errors.New("the terminal would show the password")
		}
		defer func() { restore(); c.Say("") }()
	}
	_, _ = fmt.Fprintf(c.out, "%s: ", question)
	early = c.Quiet != nil && c.Quiet.Early(c.calm)
	s, err = c.line()
	return s, early, err
}

// ask repeats a question until check takes the answer.
func ask[T any](c *Console, question string, check func(string) (T, error)) (T, error) {
	for {
		s, err := c.answer(question, false)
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
func (c *Console) secret(question string) (string, error) { return c.answer(question, true) }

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
