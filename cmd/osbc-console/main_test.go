// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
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
		"osbcadmin over SSH":             {[]string{"osbc-console", "-c", "/usr/sbin/osbc-console -osbcadmin"}, ssh, "", how{source: "192.0.2.7"}, true},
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

func (f *fake) session(t *testing.T, in string, h how) (*session, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	return &session{how: h, in: bufio.NewReader(strings.NewReader(in)), out: &out, interrupted: func() (context.Context, func()) { return context.WithCancel(t.Context()) },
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
		return out.String(), s.line(line)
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
	if _, code := ask("ssh-ed25519 AAAA\n.\n", "console key add"); code != 0 || f.got[0].Paste != "ssh-ed25519 AAAA\n" {
		t.Error("the text was not taken")
	}
	if _, code := ask("ssh-ed25519 AAAA\n", "console key add"); code == 0 || len(f.got) != 0 {
		t.Error("a text without its end was taken")
	}
}
