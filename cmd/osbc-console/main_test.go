// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cli"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const key = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

func TestTheTwoWaysIn(t *testing.T) {
	const forced = "/usr/sbin/osbc-console -key " + key
	ssh := map[string]string{"SSH_CONNECTION": "192.0.2.7 50000 192.0.2.10 22"}
	with := func(cmd string) map[string]string {
		return map[string]string{"SSH_CONNECTION": ssh["SSH_CONNECTION"], "SSH_ORIGINAL_COMMAND": cmd}
	}
	for name, c := range map[string]struct {
		args []string
		env  map[string]string
		tty  string
		want how
		ok   bool
	}{
		"the local console":              {[]string{"-osbc-console"}, nil, "tty1", how{source: "console tty1"}, true},
		"a user over SSH":                {[]string{"osbc-console", "-c", forced}, ssh, "pts/0", how{key: key, source: "192.0.2.7"}, true},
		"osbcadmin over SSH":             {[]string{"osbc-console", "-c", "/usr/sbin/osbc-console -osbcadmin " + key}, ssh, "", how{key: key, installer: true, source: "192.0.2.7"}, true},
		"osbcadmin without a key":        {[]string{"osbc-console", "-c", "/usr/sbin/osbc-console -osbcadmin"}, ssh, "", how{}, false},
		"the check of the lockdown":      {[]string{"osbc-console", "-c", "/usr/sbin/osbc-console -check"}, ssh, "", how{check: true, source: "192.0.2.7"}, true},
		"the check with a key":           {[]string{"osbc-console", "-c", "/usr/sbin/osbc-console -check " + key}, ssh, "", how{}, false},
		"one command":                    {[]string{"osbc-console", "-c", forced}, with("show status"), "", how{key: key, source: "192.0.2.7", command: "show status", once: true}, true},
		"no terminal on the console":     {[]string{"-osbc-console"}, nil, "", how{}, false},
		"SSH without a forced command":   {[]string{"-osbc-console"}, ssh, "pts/0", how{}, false},
		"SSH with a command of its own":  {[]string{"osbc-console", "-c", "/bin/sh"}, with("/bin/sh"), "", how{}, false},
		"su or cron with -c":             {[]string{"osbc-console", "-c", forced}, nil, "tty1", how{}, false},
		"more behind the forced command": {[]string{"osbc-console", "-c", forced + "; /bin/sh"}, ssh, "", how{}, false},
		"a line end behind it":           {[]string{"osbc-console", "-c", forced + "\n"}, ssh, "", how{}, false},
		"a path before it":               {[]string{"osbc-console", "-c", "/tmp" + forced}, ssh, "", how{}, false},
		"both forms":                     {[]string{"osbc-console", "-c", "/usr/sbin/osbc-console -osbcadmin -key " + key}, ssh, "", how{}, false},
		"started by hand":                {[]string{"/usr/sbin/osbc-console"}, nil, "tty1", how{}, false},
		"started by hand with the key":   {[]string{"/usr/sbin/osbc-console", "-key", key}, nil, "tty1", how{}, false},
		"the installer's form by hand":   {[]string{"/usr/sbin/osbc-console", "-osbcadmin"}, ssh, "tty1", how{}, false},
		"nothing at all":                 {nil, nil, "tty1", how{}, false},
	} {
		got, err := form(c.args, func(k string) (string, bool) { v, ok := c.env[k]; return v, ok }, c.tty)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// fake is the helper: it notes the requests and answers them.
type fake struct {
	got  []console.Request
	role string
	text string
	code int
}

// typist gives a line at a time, as a terminal does for somebody who answers one question after the other.
type typist struct{ lines []string }

func (y *typist) Read(b []byte) (int, error) {
	for len(y.lines) > 0 && y.lines[0] == "" {
		y.lines = y.lines[1:]
	}
	if len(y.lines) == 0 {
		return 0, io.EOF
	}
	n := copy(b, y.lines[0])
	y.lines[0] = y.lines[0][n:]
	return n, nil
}

func (f *fake) session(t *testing.T, in string, h how) (*session, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	return &session{how: h, in: bufio.NewReader(&typist{lines: strings.SplitAfter(in, "\n")}), out: &out, calm: time.Millisecond, short: time.Millisecond, long: patience, interrupted: func() (context.Context, func()) { return context.WithCancel(t.Context()) },
		dial: func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer func() { _ = b.Close() }()
				q, err := console.ReadRequest(b)
				if err != nil {
					t.Error(err)
					return
				}
				go func() { _, _ = b.Read(make([]byte, 16)) }()
				f.got = append(f.got, q)
				e := json.NewEncoder(b)
				if q.Who {
					_ = e.Encode(console.Reply{Name: "vera", Role: f.role})
				} else {
					_ = e.Encode(console.Reply{Text: f.text})
				}
				_ = e.Encode(console.Reply{End: true, Code: f.code})
			}()
			return a, nil
		}}, &out
}

func TestWhatAnSSHClientCanAskFor(t *testing.T) {
	for _, c := range []string{
		"", "/bin/sh", "bash -i", "sh -c id", "scp -t /etc", "scp -f /etc/shadow", "internal-sftp", "/usr/libexec/openssh/sftp-server", "rsync --server -e . /", "show status; id",
		"show status && id", "show status\nid", "show status | sh", "`id`", "$(id)", "show logs api > /etc/x", "env X=1 show status", "../osbc-console", "show\x00status", "sudo su", "show status \x1b[A",
		"git-upload-pack x", strings.Repeat("show ", 1000), "exec sh", "!sh", "help !sh",
	} {
		f := &fake{role: "admin"}
		s, _ := f.session(t, "", how{key: key, source: "192.0.2.7", command: c, once: true})
		code := s.run()
		for _, q := range f.got {
			if !q.Who && !q.Refused {
				t.Errorf("%q became %q", c, q.Words)
			}
			if q.Key != key {
				t.Errorf("%q: the key was lost", c)
			}
			if strings.Contains(strings.Join(q.Words, " "), "id") {
				t.Errorf("%q: what was typed went to the audit log", c)
			}
		}
		if code == 0 && c != "help !sh" {
			t.Errorf("%q: it says that it was done", c)
		}
	}
}

func TestOneCommandOverSSH(t *testing.T) {
	f := &fake{role: "viewer", text: "all is \x1b[31mwell\n"}
	s, out := f.session(t, "", how{key: key, source: "192.0.2.7", command: "show status", once: true})
	if code := s.run(); code != 0 || out.String() != "all is ?[31mwell\n" || len(f.got) != 2 || strings.Join(f.got[1].Words, " ") != "show status" {
		t.Fatalf("%d %q %+v", code, out, f.got)
	}
	f = &fake{role: "admin"}
	s, out = f.session(t, "", how{command: "poweroff", once: true})
	if code := s.run(); code != 2 || len(f.got) != 1 || !strings.Contains(out.String(), "confirm") {
		t.Fatalf("it went off without a yes: %d %+v", code, f.got)
	}
	s, _ = f.session(t, "", how{command: "poweroff confirm", once: true})
	if code := s.run(); code != 0 || !f.got[2].Confirmed {
		t.Fatalf("%d %+v", code, f.got)
	}
	s, _ = f.session(t, "the license\n", how{command: "license install paste", once: true})
	if code := s.run(); code != 0 || f.got[len(f.got)-1].Paste != "the license\n\n" {
		t.Fatalf("%d %+v", code, f.got[len(f.got)-1])
	}
	f.got = nil
	s, out = f.session(t, "", how{command: "console password", once: true})
	if code := s.run(); code == 0 || len(f.got) != 1 || !strings.Contains(out.String(), "ssh -t") {
		t.Fatalf("a password without a terminal: %d %s", code, out)
	}
}

func TestALoginWithoutARightEnds(t *testing.T) {
	s := &session{out: &bytes.Buffer{}, interrupted: func() (context.Context, func()) { return context.WithCancel(t.Context()) }, dial: func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }}
	if s.run() == 0 {
		t.Fatal("without the helper there is a login")
	}
	f := &fake{role: "admin"}
	s, _ = f.session(t, "", how{source: "192.0.2.7"})
	if s.run() == 0 {
		t.Fatal("a login without a terminal and without a command")
	}
}

func TestQuestionsAtATerminal(t *testing.T) {
	f := &fake{role: "admin"}
	ask := func(in, line string) (string, int) {
		f.got = nil
		s, out := f.session(t, in, how{})
		s.role, s.term = "admin", true
		s.echoOff = func() (func(), error) { return func() {}, nil }
		code := s.line(line)
		return out.String(), code
	}
	if _, code := ask("n\n", "restart"); code == 0 || len(f.got) != 0 {
		t.Error("no was taken as yes")
	}
	if _, code := ask("", "restart"); code == 0 || len(f.got) != 0 {
		t.Error("the end of the input was taken as yes")
	}
	if _, code := ask("y\n", "restart"); code != 0 || !f.got[0].Confirmed {
		t.Error("yes was not taken")
	}
	if _, code := ask("one one one one\ntwo two two two\n", "console password"); code == 0 || len(f.got) != 0 {
		t.Error("two passwords that differ were taken")
	}
	if _, code := ask("one one one one\none one one one\n", "console password"); code != 0 || f.got[0].Secret != "one one one one" {
		t.Error("the password was not taken")
	}
	const pub, print = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f me@home", "SHA256:"
	if _, code := ask("LICENSE\n.\n", "license install paste"); code != 0 || f.got[0].Paste != "LICENSE\n" {
		t.Error("the text was not taken")
	}
	// the key is shown before the question, and the question is asked after the key
	if out, code := ask(pub+"\n.\ny\n", "console key add"); code != 0 || f.got[0].Paste != pub+"\n" || !f.got[0].Confirmed || !strings.Contains(out, print) || strings.Index(out, print) > strings.Index(out, "Go on?") {
		t.Errorf("%d %s", code, out)
	}
	for _, in := range []string{pub + "\n.\nn\n", pub + "\n.\n", "ssh-ed25519 AAAA\n.\ny\n"} {
		if _, code := ask(in, "console key add"); code == 0 || len(f.got) != 0 {
			t.Errorf("%q: the key was added", in)
		}
	}
	if _, code := ask(pub+"\n", "console key add"); code == 0 || len(f.got) != 0 {
		t.Error("a text without its end was taken")
	}
}

// patience is how long a test waits for what has to come: a loaded machine takes long for little.
const patience = time.Minute

// What follows the end of a pasted text is neither a command nor the answer to a question, also when it comes in pieces.
func TestWhatIsBehindAPastedTextIsNeverRun(t *testing.T) {
	const pause = 20 * time.Millisecond
	run := func(line string, pieces ...string) (*fake, *session, int) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = r.Close(), w.Close() })
		f := &fake{role: "admin"}
		s, _ := f.session(t, "", how{})
		s.in, s.role, s.term, s.calm = bufio.NewReader(r), "admin", true, 50*pause // a loaded machine makes the pause longer, and never as long as this
		s.echoOff = func() (func(), error) { return func() {}, nil }
		s.pending = func() int { return cli.PendingInput(r) }
		s.flush = func() {
			if n := cli.PendingInput(r); n > 0 {
				_, _ = r.Read(make([]byte, n))
			}
		}
		go func() {
			for _, p := range pieces {
				time.Sleep(pause)
				_, _ = w.WriteString(p)
			}
		}()
		return f, s, s.line(line)
	}
	for name, pieces := range map[string][]string{
		"in one piece":           {"LICENSE\n.\nconsole key add\nssh-ed25519 AAAA\n.\n"},
		"in pieces":              {"LICENSE\n.\n", "console key add\n", "ssh-ed25519 AAAA\n.\n"},
		"without a line end":     {"LICENSE\n.\n", "poweroff confirm"},
		"behind a text too long": {strings.Repeat(strings.Repeat("x", 1000)+"\n", console.MaxPaste/1000+2), "poweroff confirm\n"},
	} {
		f, s, code := run("license install paste", pieces...)
		if code == 0 || len(f.got) != 0 {
			t.Errorf("%s: the text was taken", name)
		}
		if s.in.Buffered() != 0 || s.pending() != 0 {
			t.Errorf("%s: something is left for the prompt", name)
		}
	}
	// the question after the text is not answered by the text
	f, _, code := run("config import paste", "{}\n.\n", "y\n")
	if code == 0 || len(f.got) != 0 {
		t.Error("the text answered the question")
	}
	// a text that is pasted where a password is asked for
	f, _, code = run("console password", "one one one one\n", "one one one one\n", "poweroff confirm\n")
	if code == 0 || len(f.got) != 0 {
		t.Error("the text was taken as a password")
	}
	// typed ahead of the question
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	f = &fake{role: "admin"}
	s, _ := f.session(t, "", how{})
	s.in, s.role, s.term = bufio.NewReader(r), "admin", true
	s.pending = func() int { return cli.PendingInput(r) }
	s.flush = func() {
		if n := cli.PendingInput(r); n > 0 {
			_, _ = r.Read(make([]byte, n))
		}
		_ = w.Close()
	}
	_, _ = w.WriteString("y\ny\n")
	if code := s.line("poweroff"); code == 0 || len(f.got) != 0 {
		t.Error("an answer that was typed before the question counts")
	}
}

// The terminal counts only whole lines, but at a paste.
func TestTypedBeforeAQuestionIsThrownAwayAlsoWithoutALineEnd(t *testing.T) {
	s, _ := (&fake{role: "admin"}).session(t, "", how{})
	flushed := 0
	s.pending, s.flush = func() int { return 0 }, func() { flushed++ } // as the terminal answers for half a line
	if s.drop(); flushed != 1 {
		t.Error("half a line is left before the question")
	}
}

// The SBC stands still just after it looked for more input, for longer than the calm, and the rest of the paste comes meanwhile: it is looked for once more.
func TestTheRestOfAPasteThatComesWhileTheSBCStandsStillIsNoCommand(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	f := &fake{role: "admin"}
	s, _ := f.session(t, "", how{})
	s.in, s.role, s.term, s.calm = bufio.NewReader(r), "admin", true, 50*time.Millisecond
	s.raw = func() (func(), error) { return func() {}, nil }
	looks := 0
	s.pending = func() int {
		n := cli.PendingInput(r)
		if looks++; looks == 2 {
			time.Sleep(4 * s.calm)
			_, _ = w.WriteString("poweroff confirm\n")
		}
		return n
	}
	s.flush = func() {
		if n := cli.PendingInput(r); n > 0 {
			_, _ = r.Read(make([]byte, n))
		}
	}
	_, _ = w.WriteString("LICENSE\n.\n")
	if code := s.line("license install paste"); code == 0 || len(f.got) != 0 {
		t.Error("the text was taken")
	}
	if n := cli.PendingInput(r); looks < 3 || n != 0 || s.in.Buffered() != 0 {
		t.Errorf("%d bytes of the paste are left for the prompt after %d looks", n+s.in.Buffered(), looks)
	}
}

func TestEveryReadHasItsEnd(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	ended := make(chan struct{})
	go func() {
		_, _ = idleReader{r, 10 * time.Millisecond, func() { close(ended); _ = w.Close() }}.Read(make([]byte, 1))
	}()
	select {
	case <-ended:
	case <-time.After(patience):
		t.Fatal("a login that stands still in a question stays")
	}
}

func TestTheKeyOfOsbcadminGoesWithEveryRequest(t *testing.T) {
	f := &fake{role: "admin"}
	s, _ := f.session(t, "", how{key: key, installer: true, source: "192.0.2.7", command: "show status", once: true})
	if code := s.run(); code != 0 || len(f.got) != 2 || !f.got[0].Installer || !f.got[1].Installer || f.got[1].Key != key {
		t.Errorf("%d %+v", code, f.got)
	}
	f = &fake{role: "admin"}
	s, _ = f.session(t, "", how{check: true, command: "poweroff confirm", once: true})
	if code := s.run(); code != 0 || len(f.got) != 1 || !f.got[0].Check || len(f.got[0].Words) != 0 {
		t.Errorf("the check is a login: %d %+v", code, f.got)
	}
}

// A terminal that marks what is pasted says where the paste ends, however slowly it comes: nothing of it is a command.
func TestAPasteEndsWhereTheTerminalSaysSo(t *testing.T) {
	const on, off = "\x1b[200~", "\x1b[201~"
	run := func(pieces ...string) (*fake, *session, string, int) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = r.Close(), w.Close() })
		f := &fake{role: "admin"}
		s, out := f.session(t, "", how{})
		s.in, s.role, s.term, s.calm = bufio.NewReader(r), "admin", true, 20*time.Millisecond
		s.pending = func() int { return cli.PendingInput(r) }
		s.flush = func() {
			if n := cli.PendingInput(r); n > 0 {
				_, _ = r.Read(make([]byte, n))
			}
		}
		go func() {
			for i, p := range pieces {
				if i > 0 {
					time.Sleep(100 * time.Millisecond) // far longer than the calm
				}
				_, _ = w.WriteString(p)
			}
		}()
		code := s.line("license install paste")
		return f, s, out.String(), code
	}
	for name, pieces := range map[string][]string{
		"the dot in the paste":           {on + "LICENSE\nTEXT\n.\n" + off},
		"the dot in the paste, slowly":   {on + "LICENSE\n", "TEXT\n.\n", off},
		"the dot typed":                  {on + "LICENSE\nTEXT\n" + off, ".\n"},
		"no line end, and the dot typed": {on + "LICENSE\nTEXT" + off, "\n", ".\n"},
		"two pastes":                     {on + "LICENSE\n" + off, on + "TEXT\n" + off, ".\n"},
		"a terminal without marks":       {"LICENSE\nTEXT\n.\n"},
	} {
		f, s, out, code := run(pieces...)
		if code != 0 || len(f.got) != 1 || f.got[0].Paste != "LICENSE\nTEXT\n" {
			t.Errorf("%s: %d %+v %s", name, code, f.got, out)
		}
		if !strings.Contains(out, "\x1b[?2004h") || !strings.HasSuffix(out, "\x1b[?2004l") {
			t.Errorf("%s: the terminal is not asked for the marks, or goes on with them: %q", name, out)
		}
		if s.in.Buffered() != 0 || s.pending() != 0 {
			t.Errorf("%s: something is left", name)
		}
	}
	for name, pieces := range map[string][]string{
		"a command behind the dot, late":      {on + "LICENSE\n.\n", "console key add\nssh-ed25519 AAAA\n.\n" + off},
		"a command behind the dot, very late": {on + "LICENSE\n.\n", "", "", "poweroff confirm\n", off},
		"typed behind the end":                {on + "LICENSE\n" + off, "poweroff confirm\n", ".\n"},
		"on the line of the end":              {on + "LICENSE\n" + off + "poweroff confirm\n", ".\n"},
		"a text too long":                     {on + strings.Repeat(strings.Repeat("x", 1000)+"\n", console.MaxPaste/1000+2), "poweroff confirm\n", off},
	} {
		f, s, _, code := run(pieces...)
		if code == 0 || len(f.got) != 0 {
			t.Errorf("%s: the text was taken", name)
		}
		if s.in.Buffered() != 0 || s.pending() != 0 {
			t.Errorf("%s: something is left for the prompt", name)
		}
	}
}

// Without single keys half a line that comes behind an answer would not be seen: the answer does not count.
func TestATerminalThatCannotBeWatchedAnswersNothing(t *testing.T) {
	for line, in := range map[string]string{"restart": "y\n", "ha takeover confirm": ha.TakeoverPhrase + "\n", "ha switchover anyway confirm": ha.SwitchoverPhrase(3) + "\n", "license install paste": "LICENSE\n.\n", "console password": "one one one one\none one one one\n"} {
		for name, set := range map[string]func(s *session){
			"no single keys": func(s *session) { s.raw = func() (func(), error) { return nil, errors.New("no") } },
			"no number":      func(s *session) { s.pending = func() int { return -1 } },
		} {
			f := &fake{role: "admin"}
			s, _ := f.session(t, in, how{})
			s.role, s.term = "admin", true
			s.echoOff = func() (func(), error) { return func() {}, nil }
			set(s)
			if code := s.line(line); code == 0 || len(f.got) != 0 {
				t.Errorf("%s, %s: it was done", line, name)
			}
			if !s.asked {
				t.Errorf("%s: the next line is trusted", line)
			}
		}
	}
}

// A line that ends in the word anyway asks for the phrase, and sends it beside the line.
func TestAnywayAsksForThePhraseThatAllowsAudioToBeCut(t *testing.T) {
	phrase := ha.SwitchoverPhrase(3)
	f := &fake{role: "admin"}
	s, _ := f.session(t, "y\n"+phrase+"\n", how{})
	s.role, s.term = "admin", true
	s.echoOff = func() (func(), error) { return func() {}, nil }
	if code := s.line("poweroff anyway"); code != 0 || len(f.got) != 1 || f.got[0].Phrase != phrase || f.got[0].Secret != "" {
		t.Fatalf("%d %+v", code, f.got)
	}
}

// A forced upgrade shows its risks before it asks for the phrase, also on a line that ends in confirm.
func TestAForcedUpgradeShowsItsRisksBeforeThePhrase(t *testing.T) {
	for _, c := range []struct{ line, in string }{{"upgrade apply usb anyway", "y\n" + upgrade.ForcePhrase + "\n"}, {"upgrade apply upload anyway confirm", upgrade.ForcePhrase + "\n"}} {
		f := &fake{role: "admin"}
		s, out := f.session(t, c.in, how{})
		s.role, s.term = "admin", true
		s.echoOff = func() (func(), error) { return func() {}, nil }
		if code := s.line(c.line); code != 0 || len(f.got) != 1 || f.got[0].Phrase != upgrade.ForcePhrase {
			t.Fatalf("%q: %d %+v", c.line, code, f.got)
		}
		said := out.String()
		risks, asked := strings.Index(said, "911 calls"), strings.Index(said, "Phrase: ")
		if risks < 0 || asked < risks || !strings.Contains(said, upgrade.ForcePhrase) || strings.Contains(said, "If calls would lose their audio") {
			t.Errorf("%q: %s", c.line, said)
		}
	}
}
