// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux || darwin

package installer

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ptytest"
)

// These tests ask the questions on a real terminal. The program is this test itself, started once more: the answers go to a file.
const (
	envAnswers = "OSBC_TEST_INSTALLER_ANSWERS"
	envDisk    = "OSBC_TEST_INSTALLER_DISK"
	envCalm    = "OSBC_TEST_INSTALLER_CALM"
)

func TestTheProgramOfTheTerminalTests(t *testing.T) {
	file := os.Getenv(envAnswers)
	if file == "" {
		t.Skip("only for the tests with a terminal")
	}
	c := NewConsole(os.Stdin, os.Stdout)
	c.AtTerminal(os.Stdin)
	var err error
	if c.calm, err = time.ParseDuration(os.Getenv(envCalm)); err != nil {
		t.Fatal(err)
	}
	var a Answers
	if os.Getenv(envDisk) != "" {
		a, err = Ask(c, host())
	} else {
		a, err = AskSetup(c, host().NICs)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(a) //nolint:gosec // the password of a test
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+".new", b, 0o600); err != nil { //nolint:gosec // a file of the test
		t.Fatal(err)
	}
	if err := os.Rename(file+".new", file); err != nil { //nolint:gosec // a file of the test
		t.Fatal(err)
	}
	os.Exit(0)
}

// asked is a question with its answer; about is the part of the questions in which it comes.
type asked struct{ about, question, answer string }

// every question gets a text, so that an answer that is skipped or counts twice shows in the result.
func everyQuestion(disk bool) []asked {
	const m, s, n, a = "Management link:", "Service link:", "Name servers:", "The first administrator"
	q := []asked{
		{"", "Host name of this node: ", "sbc-east-1"},
		{"", "Disk to install on (it is erased): ", "1"},
		{m, "make a bond): ", "1"}, {m, "VLAN tag (empty: none): ", "10"}, {m, "like 10.0.0.5/24: ", "10.0.0.5/24"}, {m, "Gateway (empty: none): ", "10.0.0.1"},
		{m, "separated by commas): ", "10.0.0.0/24"},
		{s, "make a bond): ", "2"}, {s, "VLAN tag (empty: none): ", "20"}, {s, "like 10.0.0.5/24: ", "192.0.2.10/24"}, {s, "Gateway (empty: none): ", "192.0.2.1"},
		{s, "Another service link? (y/n): ", "n"}, {s, "active/standby pair? (y/n): ", "n"},
		{n, "Name servers (addresses, separated by commas): ", "10.0.0.2"},
		{a, "User name: ", "vera"}, {a, "Password (12 characters or more, not shown): ", goodPassword}, {a, "The same password again: ", goodPassword},
		{a, "SSH public key (one line, or empty): ", goodKey},
	}
	if disk {
		return append(q, asked{a, "Type install, change or cancel: ", "install"}, asked{a, "to erase it (sda): ", "sda"})
	}
	return append(q[:1:1], append(q[2:], asked{a, "Type setup, change or cancel: ", "setup"})...)
}

type person struct {
	*ptytest.Terminal
	t    *testing.T
	file string
	at   int // where the next question is looked for on the screen
}

func atTheQuestions(t *testing.T, disk bool, calm time.Duration) *person {
	t.Helper()
	p := &person{t: t, file: filepath.Join(t.TempDir(), "answers")}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTheProgramOfTheTerminalTests$") //nolint:gosec,noctx // this test itself
	cmd.Env = append(os.Environ(), envAnswers+"="+p.file, envCalm+"="+calm.String())
	if disk {
		cmd.Env = append(cmd.Env, envDisk+"=1")
	}
	p.Terminal = ptytest.Start(t, cmd)
	return p
}

// next waits for a question, which must be q and stand in its part.
func (p *person) next(q asked) {
	p.t.Helper()
	p.Until("a question", func() bool { return strings.HasSuffix(p.Screen()[p.at:], ": ") })
	s := p.Screen()
	if !strings.HasSuffix(s, q.question) || !strings.Contains(s, q.about) {
		p.t.Fatalf("not %q", q.question)
	}
	p.at = len(s)
}

func (p *person) result(want []asked) {
	p.t.Helper()
	if err := p.Ended(); err != nil {
		p.t.Fatal(err)
	}
	b, err := os.ReadFile(p.file)
	if err != nil {
		p.t.Fatal(err)
	}
	var got Answers
	if err := json.Unmarshal(b, &got); err != nil {
		p.t.Fatal(err)
	}
	var lines []string
	for _, q := range want {
		lines = append(lines, q.answer)
	}
	disk := strings.HasSuffix(want[len(want)-1].question, "(sda): ")
	var a Answers
	if disk {
		a, _, err = answer(p.t, host(), lines...)
	} else {
		a, err = AskSetup(NewConsole(strings.NewReader(strings.Join(lines, "\n")+"\n"), &strings.Builder{}), host().NICs)
	}
	if err != nil {
		p.t.Fatal(err)
	}
	if !reflect.DeepEqual(got, a) {
		p.t.Errorf("got %+v, want %+v", got, a)
	}
	if strings.Contains(p.Screen(), goodPassword) {
		p.t.Error("the password is on the screen")
	}
}

// forBoth runs a test with the questions of the set-up and, for some, with those of the installation: they are nearly the same, and the tests take long.
func forBoth(t *testing.T, name string, f func(t *testing.T, disk bool)) {
	for _, disk := range []bool{false, true} {
		if disk && !slices.Contains([]string{"Enter", "CR LF", "text", "at once", "empty"}, name) {
			continue
		}
		n := name + ", set-up"
		if disk {
			n = name + ", installation"
		}
		t.Run(n, func(t *testing.T) { t.Parallel(); f(t, disk) })
	}
}

// Some terminals send two bytes for Enter, and some people press it twice: the next question is asked once, and is not answered by it. The rest of a text that was pasted is no
// answer either.
func TestAtATerminalWhatComesWithAnAnswerIsNotTheNextOne(t *testing.T) {
	for end, name := range map[string]string{"\r": "Enter", "\r\n": "CR LF", "\r\x00": "CR NUL", "\r\r": "Enter twice", "\r\n\r\n": "CR LF twice", "\r7\r": "text", "\r7": "text without an end"} {
		forBoth(t, name, func(t *testing.T, disk bool) {
			p, all := atTheQuestions(t, disk, 500*time.Millisecond), everyQuestion(disk)
			for _, q := range all {
				p.next(q)
				p.Send(q.answer + end)
			}
			p.result(all)
		})
	}
}

// The second byte comes when the next question is there: it is asked again.
func TestAtATerminalALateLineEndIsNoAnswer(t *testing.T) {
	const calm = 3 * time.Second // long, so that a loaded machine sends the byte in it
	for name, late := range map[string]func(p *person){
		"at once":                 func(p *person) { p.Send("\n") },
		"later":                   func(p *person) { time.Sleep(calm / 6); p.Send("\n") },
		"the machine is paused":   func(p *person) { p.Stop(calm*3/2, func() { p.Send("\n") }) },
		"NUL and a second Enter":  func(p *person) { p.Send("\x00"); time.Sleep(calm / 10); p.Send("\r") },
		"with a NUL in the front": func(p *person) { p.Send("\x00\n") },
	} {
		forBoth(t, name, func(t *testing.T, disk bool) {
			p, all := atTheQuestions(t, disk, calm), everyQuestion(disk)
			hints := 0
			for i, q := range all {
				p.next(q)
				if name != "the machine is paused" || i%4 == 3 { // it takes long
					late(p)
					p.next(q)
					hints++
					if q.question == "VLAN tag (empty: none): " { // the reason is said once
						p.Send("\n")
						p.next(q)
					}
				}
				p.Send(q.answer + "\r")
			}
			p.result(all)
			if n := strings.Count(p.Screen(), "press Enter again to leave it empty"); n != hints {
				t.Errorf("the reason is there %d times, want %d", n, hints)
			}
		})
	}
	forBoth(t, "a late NUL is not a part of the answer", func(t *testing.T, disk bool) {
		p, all := atTheQuestions(t, disk, calm), everyQuestion(disk)
		for _, q := range all {
			p.next(q)
			p.Send("\x00" + q.answer + "\r")
		}
		p.result(all)
	})
}

// An empty answer is one when a person gives it.
func TestAtATerminalAnEmptyAnswerCounts(t *testing.T) {
	forBoth(t, "empty", func(t *testing.T, disk bool) {
		const calm = 200 * time.Millisecond
		p, all := atTheQuestions(t, disk, calm), everyQuestion(disk)
		for i := range all {
			q := &all[i]
			p.next(*q)
			if strings.Contains(q.question, "mpty") {
				q.answer = ""
				p.Until("the next question", func() bool { // a loaded machine asks again
					time.Sleep(5 * calm)
					p.Send("\r")
					time.Sleep(2 * calm)
					s := p.Screen()[p.at:]
					return strings.HasSuffix(s, ": ") && !strings.HasSuffix(s, q.question)
				})
				continue
			}
			p.Send(q.answer + "\r")
		}
		p.result(all)
	})
}
