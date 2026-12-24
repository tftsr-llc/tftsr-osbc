// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux || darwin

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
	"github.com/tftsr-llc/tftsr-osbc/internal/ptytest"
)

// These tests run the console on a real terminal, with its editor and the changes between whole lines and single keys. The program is this test itself, started once more:
// what the login asks the helper goes to a file.
const (
	envLog  = "OSBC_TEST_CONSOLE_LOG"
	envCalm = "OSBC_TEST_CONSOLE_CALM"
	envLong = "OSBC_TEST_CONSOLE_LONG"
)

func TestTheProgramOfTheTerminalTests(t *testing.T) {
	log := os.Getenv(envLog)
	if log == "" {
		t.Skip("only for the tests with a terminal")
	}
	wait := func(name string) time.Duration {
		d, err := time.ParseDuration(os.Getenv(name))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	s := &session{in: bufio.NewReaderSize(os.Stdin, 4096), out: os.Stdout, term: true, calm: wait(envCalm), short: wait(envCalm) * 3 / 10, long: wait(envLong), interrupted: interrupts,
		nics: func() ([]installer.NIC, error) {
			return []installer.NIC{{Name: "eno1", MAC: "ac:1f:6b:00:00:01", Up: true}, {Name: "eno2", MAC: "ac:1f:6b:00:00:02", Up: true}}, nil
		},
		dial: func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				q, err := console.ReadRequest(b)
				if err != nil {
					return
				}
				go func() { _, _ = b.Read(make([]byte, 16)) }()
				e := json.NewEncoder(b)
				if q.Who {
					_ = e.Encode(console.Reply{Name: "vera", Role: "admin"})
				} else {
					l := strings.Join(q.Words, " ")
					if q.Confirmed {
						l += " confirm"
					}
					if q.Refused {
						l = "refused"
					}
					if l == "setup" {
						l += " " + q.Paste
					}
					f, err := os.OpenFile(log, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // a file of the test
					if err == nil {
						_, _ = f.WriteString(l + "\n")
						_ = f.Close()
					}
				}
				_ = e.Encode(console.Reply{End: true})
			}()
			return a, nil
		}}
	s.at(os.Stdin)
	os.Exit(s.run())
}

type login struct {
	*ptytest.Terminal
	t   *testing.T
	log string
}

func atATerminal(t *testing.T, calm, long time.Duration) *login {
	t.Helper()
	l := &login{t: t, log: filepath.Join(t.TempDir(), "asked")}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTheProgramOfTheTerminalTests$") //nolint:gosec,noctx // this test itself
	cmd.Env = append(os.Environ(), envLog+"="+l.log, envCalm+"="+calm.String(), envLong+"="+long.String())
	l.Terminal = ptytest.Start(t, cmd)
	l.Shows("osbc> ", 1)
	return l
}

// asked are the commands that reached the helper.
func (l *login) asked() []string {
	b, err := os.ReadFile(l.log)
	if err != nil || !strings.HasSuffix(string(b), "\n") { // it is there before the line is
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// run is a person who types a command and presses Enter, again when it was not taken.
func (l *login) run(line, until string) {
	l.t.Helper()
	n := strings.Count(l.Screen(), until)
	l.Send(line)
	last := time.Time{}
	l.Until(line+" shows "+until, func() bool {
		if time.Since(last) > 2*time.Second {
			time.Sleep(300 * time.Millisecond)
			l.Send("\r")
			last = time.Now()
		}
		return strings.Count(l.Screen(), until) > n
	})
}

// onlyThen types show version at the prompt, which must be the next thing that runs.
func (l *login) onlyThen(before ...string) {
	l.t.Helper()
	if want := append(before, "show version"); !l.shown(want) {
		l.t.Errorf("asked for %q, want %q", l.asked(), want)
	}
}

func (l *login) shown(want []string) bool {
	l.t.Helper()
	l.Send("show version")
	last := time.Time{}
	l.Until("show version", func() bool {
		if time.Since(last) > 2*time.Second {
			time.Sleep(300 * time.Millisecond)
			l.Send("\r")
			last = time.Now()
		}
		return slices.Contains(l.asked(), "show version")
	})
	return slices.Equal(l.asked(), want)
}

const (
	sentence = ha.TakeoverPhrase
	tail     = "poweroff confirm\r"
	why      = "the rest of what was pasted"
)

func TestAtATerminalNothingBehindAnAnswerIsACommand(t *testing.T) {
	const calm = 4 * time.Second // long, so that a loaded machine sends the second piece in it
	for _, c := range []struct {
		name, line, question string
		answer               func(l *login)
	}{
		{"a text in one piece", "license install paste", "a dot", func(l *login) { l.Send("LICENSE\r.\r" + tail) }},
		{"a text in pieces", "license install paste", "a dot", func(l *login) {
			l.Send("LICENSE\r.\r")
			time.Sleep(calm / 4)
			l.Send(tail)
		}},
		{"no line end", "license install paste", "a dot", func(l *login) {
			l.Send("LICENSE\r.\r")
			time.Sleep(calm / 4)
			l.Send("poweroff confirm")
		}},
		{"the machine is paused behind the text", "license install paste", "a dot", func(l *login) {
			l.Send("LICENSE\r.\r")
			time.Sleep(calm / 4)
			l.Stop(calm*3/2, nil)
			time.Sleep(50 * time.Millisecond)
			l.Send(tail)
		}},
		{"it comes while the machine is paused", "license install paste", "a dot", func(l *login) {
			l.Send("LICENSE\r.\r")
			time.Sleep(calm / 4)
			l.Stop(calm*3/2, func() { l.Send(tail) })
		}},
		{"yes", "restart", "Go on?", func(l *login) { l.Send("y\r" + tail) }},
		{"yes, in pieces", "restart", "Go on?", func(l *login) {
			l.Send("y\r")
			time.Sleep(calm / 40)
			l.Send(tail)
		}},
		{"yes, and the machine is paused", "restart", "Go on?", func(l *login) {
			l.Stop(calm/2, func() { l.Send("y\r"); time.Sleep(20 * time.Millisecond); l.Send(tail) })
		}},
		{"no", "restart", "Go on?", func(l *login) { l.Send("n\r" + tail) }},
		{"the sentence", "ha takeover confirm", "Sentence: ", func(l *login) { l.Send(sentence + "\r" + tail) }},
		{"the sentence, in pieces", "ha takeover confirm", "Sentence: ", func(l *login) {
			l.Send(sentence + "\r")
			time.Sleep(calm / 4)
			l.Send(tail)
		}},
		{"a passphrase", "console password", "New password", func(l *login) {
			l.Send("one one one one\r")
			l.Shows("The same again", 1)
			l.Send("one one one one\r" + tail)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l := atATerminal(t, calm, patience)
			l.run(c.line, c.question)
			c.answer(l)
			l.Shows("othing was done", 1)
			l.onlyThen()
		})
	}
}

// What comes when the command has ended is not run by the Enter that comes with it. It stands at the prompt, with the reason, for the person.
func TestAtATerminalTheRestOfAPasteWaitsForThePerson(t *testing.T) {
	const calm = 300 * time.Millisecond
	for _, c := range []struct {
		name, line, question, answer, done string
		late                               []string
	}{
		{"behind a text", "license install paste", "a dot", "LICENSE\r.\r", "license install paste", []string{tail}},
		{"behind yes", "restart", "Go on?", "y\r", "restart confirm", []string{tail}},
		{"behind the sentence", "ha takeover confirm", "Sentence: ", sentence + "\r", "ha takeover confirm", []string{tail}},
		{"behind an empty line", "restart", "Go on?", "y\r", "restart confirm", []string{"\r" + tail}},
		{"behind empty lines that come alone", "restart", "Go on?", "y\r", "restart confirm", []string{"\r", "\r", tail}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l := atATerminal(t, calm, patience)
			l.run(c.line, c.question)
			l.Send(c.answer)
			l.Until("the command runs", func() bool { return len(l.asked()) == 1 })
			time.Sleep(500 * time.Millisecond) // the prompt is there
			for _, p := range c.late {
				l.Send(p)
				time.Sleep(300 * time.Millisecond)
			}
			l.Shows(why, 1)
			if got := l.asked(); !slices.Equal(got, []string{c.done}) {
				t.Fatalf("%q", got)
			}
			l.Until("the person presses Enter", func() bool {
				time.Sleep(500 * time.Millisecond)
				if len(l.asked()) > 1 {
					return true
				}
				l.Send("\r")
				return false
			})
			if got := l.asked(); !slices.Equal(got, []string{c.done, "poweroff confirm"}) {
				t.Errorf("%q", got)
			}
		})
	}
}

// A person who answers is not kept waiting, and the next command is an ordinary one.
func TestAtATerminalAPersonAnswers(t *testing.T) {
	t.Parallel()
	l := atATerminal(t, time.Second, patience)
	l.run("restart", "Go on?")
	l.Type("y\r")
	l.Until("restart", func() bool { return len(l.asked()) == 1 })
	l.onlyThen("restart confirm")
	if strings.Contains(l.Screen(), why) && strings.Count(l.Screen(), why) > 1 {
		t.Error("a person is told about a paste again and again")
	}
}

// Some terminals send two bytes for Enter, and some people press it twice: that is no text behind the answer.
func TestAtATerminalALineEndIsNoText(t *testing.T) {
	const calm = 4 * time.Second
	for end, name := range map[string]string{"\r\n": "CR LF", "\r\x00": "CR NUL", "\r\r": "Enter twice", "\r\n\r\n": "CR LF twice"} {
		for _, c := range []struct{ line, question, answer, want string }{
			{"restart", "Go on?", "y" + end, "restart confirm"},
			{"ha takeover confirm", "Sentence: ", sentence + end, "ha takeover confirm"},
			{"license install paste", "a dot", "LICENSE" + end + "." + end, "license install paste"},
			{"console password", "New password", "one one one one" + end, "console password"},
		} {
			t.Run(name+", "+c.line, func(t *testing.T) {
				t.Parallel()
				l := atATerminal(t, time.Second, patience)
				l.run(c.line, c.question)
				l.Send(c.answer)
				if c.line == "console password" {
					l.Shows("The same again", 1)
					time.Sleep(200 * time.Millisecond)
					l.Send(c.answer)
				}
				l.Until("an end", func() bool { return len(l.asked()) > 0 || strings.Contains(l.Screen(), "othing was done") })
				l.onlyThen(c.want)
			})
			t.Run(name+", "+c.line+", and text", func(t *testing.T) {
				t.Parallel()
				l := atATerminal(t, calm, patience)
				l.run(c.line, c.question)
				l.Send(c.answer)
				if c.line == "console password" {
					l.Shows("The same again", 1)
					time.Sleep(200 * time.Millisecond)
					l.Send(c.answer)
				}
				time.Sleep(calm / 20)
				l.Send(tail)
				l.Shows("othing was done", 1)
				l.onlyThen()
			})
		}
	}
	t.Run("Enter again, later", func(t *testing.T) {
		t.Parallel()
		l := atATerminal(t, calm, patience)
		l.run("ha takeover confirm", "Sentence: ")
		l.Send(sentence + "\r")
		time.Sleep(calm / 4)
		l.Send("\r")
		l.Until("the command runs", func() bool { return len(l.asked()) > 0 || strings.Contains(l.Screen(), "othing was done") })
		l.onlyThen("ha takeover confirm")
	})
}

// The second byte of Enter does not answer the next question of the set-up, and what follows the last one is no command.
func TestAtATerminalTheSetUpAsksEveryQuestion(t *testing.T) {
	const phrase = "correct horse battery"
	for _, end := range []string{"\r", "\r\n", "\r\x00"} {
		t.Run(fmt.Sprintf("%q", end), func(t *testing.T) {
			t.Parallel()
			l := atATerminal(t, time.Second, patience)
			l.run("setup", "Host name of this node: ")
			var a installer.Answers
			for i, q := range [][2]string{{"node: ", "sbc-1"}, {"a bond): ", "1"}, {"(empty: none): ", "10"}, {"10.0.0.5/24: ", "10.0.0.5/24"}, {"(empty: none): ", "10.0.0.1"}, {"commas): ", "10.0.0.0/24"},
				{"a bond): ", "2"}, {"(empty: none): ", "20"}, {"10.0.0.5/24: ", "192.0.2.10/24"}, {"(empty: none): ", "192.0.2.1"}, {"link? (y/n): ", "n"}, {"pair? (y/n): ", "n"},
				{"commas): ", "10.0.0.2"}, {"name: ", "vera"}, {"shown): ", phrase}, {"again: ", phrase}, {"or empty): ", ""}, {"cancel: ", "setup"}} {
				l.Until(fmt.Sprintf("question %d, %s", i+1, q[0]), func() bool { return strings.HasSuffix(l.Screen(), q[0]) })
				if q[1] == "" {
					time.Sleep(3 * time.Second) // a person who means nothing
				}
				l.Send(q[1] + end)
			}
			l.Until("the set-up", func() bool { return len(l.asked()) > 0 })
			if err := json.Unmarshal([]byte(strings.TrimPrefix(l.asked()[0], "setup ")), &a); err != nil {
				t.Fatalf("%v: %q", err, l.asked())
			}
			if len(a.Links) != 4 || a.Links[1].Gateway != "10.0.0.1" || a.Links[1].VLANID != 10 || a.Links[3].Gateway != "192.0.2.1" || a.Links[3].VLANID != 20 || a.Admin != "vera" || a.Password != phrase || strings.Contains(l.Screen(), phrase) {
				t.Errorf("%+v", a)
			}
			l.onlyThen(l.asked()[0])
		})
	}
}

// After Ctrl-C the next line is held again, and the reason is said again.
func TestAtATerminalTheReasonIsSaidAgain(t *testing.T) {
	t.Parallel()
	l := atATerminal(t, 300*time.Millisecond, patience)
	l.run("restart", "Go on?")
	l.Send("y\r")
	l.Until("the command runs", func() bool { return len(l.asked()) == 1 })
	for i := 1; i <= 2; i++ {
		time.Sleep(500 * time.Millisecond)
		l.Send(tail)
		l.Shows(why, i)
		l.Send("\x03")
		l.Shows("^C", i)
	}
	l.onlyThen("restart confirm")
}

func TestAtATerminalThatIsPutBackWhenTheLoginEnds(t *testing.T) {
	t.Run("a paste without an end", func(t *testing.T) {
		t.Parallel()
		l := atATerminal(t, 500*time.Millisecond, time.Second)
		l.run("license install paste", "a dot")
		l.Send("LICENSE\r.\r")
		l.Until("the end", func() bool {
			if strings.Contains(l.Screen(), "does not end") {
				return true
			}
			l.Send("more\r")
			return false
		})
		if err := l.Ended(); err == nil {
			t.Error("the login goes on")
		}
		if !l.Cooked() {
			t.Error("the terminal stays in the mode of the console")
		}
	})
	t.Run("Ctrl-C in a paste that lost its end", func(t *testing.T) {
		t.Parallel()
		l := atATerminal(t, 500*time.Millisecond, patience)
		l.run("license install paste", "a dot")
		l.Send("\x1b[200~LICENSE\r.\r")
		time.Sleep(time.Second)
		l.Send("\x03")
		if err := l.Ended(); err == nil {
			t.Error("the login goes on")
		}
		if !l.Cooked() {
			t.Error("the terminal stays in the mode of the console")
		}
	})
}
