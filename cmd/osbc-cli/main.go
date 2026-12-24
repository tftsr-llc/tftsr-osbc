// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-cli is the command line client of the management API: an interactive hierarchical shell (show, configure, set, diff,
// commit, confirm, rollback, users, tokens, audit), a one-shot command (`osbc-cli show status`) and a script runner (`osbc-cli -f FILE`).
// It only calls the API, so it cannot do what the API refuses, and the GUI, the API and the CLI always agree.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cli"
)

// endsTheProcess are the signals that end osbc-cli, with the exit status of a process they end (128 and the number of the signal). Ctrl-C is
// not one: it interrupts the running command, and at the prompt it clears the line.
var endsTheProcess = map[os.Signal]int{syscall.SIGTERM: 143, syscall.SIGHUP: 129, syscall.SIGQUIT: 131}

func main() {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv, cli.IsTerminal(os.Stdin), sigs))
}

// run returns 0 done, 1 a command failed, 2 bad usage or no way to reach the server.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, terminal bool, sigs <-chan os.Signal) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	fs := flag.NewFlagSet("osbc-cli", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", getenv("OSBC_SERVER"), "the API, an https URL such as https://192.0.2.10:8443 (or OSBC_SERVER)")
	ca := fs.String("ca", getenv("OSBC_CA"), "the CAs that sign the server's certificate (PEM; the system's by default, or OSBC_CA)")
	tokenFile := fs.String("token-file", "", "a file holding an API token (mode 0600); OSBC_TOKEN is the token itself")
	sessionPath := fs.String("session", "", "where login keeps the session (default ~/.config/osbc-cli/session)")
	asJSON := fs.Bool("json", false, "show prints what the API answered, as JSON")
	script := fs.String("f", "", "run the commands in this file (- is standard input); the first failure ends the run")
	noHistory := fs.Bool("no-history", false, "do not keep the commands typed at the prompt (also OSBC_NO_HISTORY=1); by default they are kept in osbc-cli/history in the user configuration directory")
	pwStdin := fs.Bool("password-stdin", false, "read a password from a line of standard input when a command asks for one (only with a command or -f FILE, where standard input is free)")
	fs.Usage = func() {
		out(stderr, "usage: osbc-cli [-server URL] [-ca FILE] [-token-file FILE] [-json] [-f FILE | COMMAND...]")
		out(stderr, "       with no command and no -f: an interactive shell on a terminal, or the commands on standard input")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if *script != "" && len(rest) > 0 {
		out(stderr, "osbc-cli: give a command or -f, not both")
		return 2
	}
	if *pwStdin && *script == "" && len(rest) == 0 {
		out(stderr, "osbc-cli: -password-stdin needs a command or -f FILE: standard input cannot be the commands and the passwords at once")
		return 2
	}
	if *pwStdin && *script == "-" {
		out(stderr, "osbc-cli: -password-stdin cannot be used with -f -")
		return 2
	}
	sp := *sessionPath
	if sp == "" {
		p, err := cli.SessionFile()
		if err != nil {
			sp = ""
		} else {
			sp = p
		}
	}
	now := time.Now()
	var sess *cli.Session
	if sp != "" {
		var err error
		if sess, err = cli.LoadSession(sp, now); err != nil {
			out(stderr, "osbc-cli:", err)
			return 2
		}
	}
	if *server == "" && sess != nil {
		*server = sess.Server
	}
	if *server == "" {
		out(stderr, "osbc-cli: no server: give -server https://HOST:PORT (or OSBC_SERVER)")
		return 2
	}
	token, err := pickToken(*tokenFile, getenv("OSBC_TOKEN"), sess, *server)
	if err != nil {
		out(stderr, "osbc-cli:", err)
		return 2
	}
	client, err := cli.NewClient(*server, *ca, token)
	if err != nil {
		out(stderr, "osbc-cli:", err)
		return 2
	}
	in := bufio.NewReader(stdin)
	s := &cli.Shell{Client: client, Out: stdout, Err: stderr, In: in, JSON: *asJSON, Server: *server, SessionPath: sp}
	switch {
	case terminal:
		// the password is read from the shell's own reader, with the terminal's echo off: what was typed ahead (the password, pasted after
		// the command) is there, and is not run as a command
		s.Password = func(prompt string) (string, error) { return cli.ReadPassword(os.Stdin, in, stderr, prompt) }
	case *pwStdin:
		s.Password = func(string) (string, error) {
			line, err := cli.ReadLine(in)
			if err != nil && line == "" {
				return "", errors.New("no password on standard input")
			}
			return line, nil
		}
	default:
		s.Password = func(string) (string, error) {
			return "", errors.New("there is no terminal to ask on: use -password-stdin, or log in with an API token (-token-file, OSBC_TOKEN)")
		}
	}
	if sigs != nil {
		go func() {
			for sig := range sigs {
				if code, ends := endsTheProcess[sig]; ends {
					time.AfterFunc(500*time.Millisecond, func() { os.Exit(code) }) // whatever blocks the restore (a stopped terminal) does not hold the exit
					cli.RestoreTerminal()                                          // os.Exit skips the deferred calls that put the terminal back
					os.Exit(code)
				}
				if !s.Interrupt() { // Ctrl-C at the prompt: nothing is running, the shell goes on
					out(stderr, "^C (exit leaves)")
				}
			}
		}()
	}
	switch {
	case len(rest) > 0:
		if err := s.Exec(ctx, strings.Join(rest, " ")); err != nil && !errors.Is(err, cli.ErrExit) {
			out(stderr, "error:", cli.Safe(err))
			return 1
		}
		return 0
	case *script != "":
		f := stdin
		if *script != "-" {
			fh, err := os.Open(*script) //nolint:gosec // the operator's script
			if err != nil {
				out(stderr, "osbc-cli:", err)
				return 2
			}
			defer func() { _ = fh.Close() }()
			f = fh
		}
		s.In = bufio.NewReader(f)
		if err := s.Run(ctx, true); err != nil {
			return 1
		}
		return 0
	}
	s.Interactive = terminal
	if f, ok := stdin.(*os.File); ok && terminal {
		s.Editor = lineEditor(f, in, stdout, stderr, s, *noHistory || getenv("OSBC_NO_HISTORY") != "")
		s.FlushInput = func() { cli.FlushInput(f) }
		q := &cli.Quiet{In: in, Raw: func() (func(), error) { return cli.TakeTerminal(func() (func(), error) { return cli.RawMode(f) }) },
			Flush: s.FlushInput, Pending: func() int { return cli.PendingInput(f) }}
		s.Behind = func(first time.Duration) bool { some, _ := q.Settle(first, cli.Calm, cli.LongPaste); return some }
	}
	if terminal {
		out(stdout, "osbc-cli: ? lists the commands, Tab completes, the arrows recall; exit leaves.")
	}
	if err := s.Run(ctx, !terminal); err != nil {
		return 1
	}
	return 0
}

// pickToken chooses the token to use: a file the user named, the environment, or the session kept by login (only for the server it was
// made for: a token is never sent to another one).
func pickToken(file, env string, sess *cli.Session, server string) (string, error) {
	switch {
	case file != "":
		return cli.ReadTokenFile(file)
	case env != "":
		return strings.TrimSpace(env), nil
	case sess != nil && sess.Server == server:
		return sess.Token, nil
	}
	return "", nil
}

// lineEditor is the editor of a terminal: editing keys, completion of the shell's commands and, unless the user said no, a history kept in a
// private file of their own. A history file that cannot be trusted is said, and the history is then kept in memory only.
func lineEditor(f *os.File, in *bufio.Reader, stdout, stderr io.Writer, s *cli.Shell, noHistory bool) *cli.Editor {
	path := ""
	if !noHistory {
		path = cli.DefaultHistoryFile()
	}
	h, err := cli.LoadHistory(path, 1000)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-cli: the history is not kept:", err)
		h, _ = cli.LoadHistory("", 1000)
	}
	return &cli.Editor{
		In: in, Out: stdout, History: h, Complete: s.Complete,
		Width:   func() int { return cli.TerminalWidth(f) },
		Raw:     func() (func(), error) { return cli.RawMode(f) },
		Flush:   func() { cli.FlushInput(f) },
		Pending: func() int { return cli.PendingInput(f) },
	}
}
