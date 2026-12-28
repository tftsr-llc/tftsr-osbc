// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-console is the login shell of osbcadmin (docs/CONSOLE.md), on the local console and over SSH: a fixed set of commands of the SBC, and nothing else. It has no
// rights and starts no program: what a command does is done by the root helper behind a socket (internal/console/host), which checks everything again.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/cli"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const (
	// idle ends a login that waits this long for a key, at the prompt or in the middle of a question or a pasted text.
	idle = 15 * time.Minute
)

// idleReader ends the login when a read waits too long.
type idleReader struct {
	r    io.Reader
	wait time.Duration
	end  func()
}

func (i idleReader) Read(b []byte) (int, error) {
	t := time.AfterFunc(i.wait, i.end)
	defer t.Stop()
	return i.r.Read(b)
}

// how is what a login is: who, from where, and the one command of `ssh host COMMAND`.
type how struct {
	key, source string
	command     string
	once        bool
	installer   bool // the key is one of osbcadmin
	check       bool // no login: the lockdown asks whether the console answers
}

var forcedRe = regexp.MustCompile(`^` + regexp.QuoteMeta(console.Program) + ` (?:(` + console.ArgInstaller + `|` + console.ArgKey + `) (SHA256:[A-Za-z0-9+/]{43})|` + console.ArgCheck + `)$`)

var errForm = errors.New("this login is not one of the console")

// form reads how the program was started. There are two ways and no other: login starts it as the shell on the local console, and sshd starts it as the shell with the forced
// command of the key. The command that an SSH client asks for is only a text in the environment.
func form(args []string, env func(string) (string, bool), tty string) (how, error) {
	conn, ssh := env("SSH_CONNECTION")
	switch {
	case len(args) == 1 && strings.HasPrefix(args[0], "-") && !ssh:
		if tty == "" {
			return how{}, errForm
		}
		return how{source: "console " + tty}, nil
	case len(args) == 3 && args[1] == "-c" && ssh:
		m := forcedRe.FindStringSubmatch(args[2])
		if m == nil {
			return how{}, errForm
		}
		h := how{key: m[2], installer: m[1] == console.ArgInstaller, check: m[1] == ""}
		h.source, _, _ = strings.Cut(conn, " ")
		h.command, h.once = env("SSH_ORIGINAL_COMMAND")
		return h, nil
	}
	return how{}, errForm
}

func terminalName() string {
	if !cli.IsTerminal(os.Stdin) {
		return ""
	}
	p, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return "terminal"
	}
	return strings.TrimPrefix(p, "/dev/")
}

func main() {
	h, err := form(os.Args, os.LookupEnv, terminalName())
	os.Clearenv()
	signal.Ignore(syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE)
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGQUIT, syscall.SIGHUP, syscall.SIGTERM)
	go func() {
		// sshd ends without a word to a command that has no terminal: its parent is another one then
		parent, t := os.Getppid(), time.NewTicker(5*time.Second)
		for {
			select {
			case <-quit:
				end()
			case <-t.C:
				if os.Getppid() != parent {
					end()
				}
			}
		}
	}()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	term := cli.IsTerminal(os.Stdin)
	in := idleReader{os.Stdin, idle, func() {
		_, _ = fmt.Fprint(os.Stdout, "\r\nNobody typed for 15 minutes: the login ends.\r\n")
		end()
	}}
	s := &session{how: h, in: bufio.NewReaderSize(in, 4096), out: os.Stdout, term: term, calm: cli.Calm, short: cli.AnswerCalm, long: cli.LongPaste, interrupted: interrupts, nics: installer.FindNICs,
		dial: func(ctx context.Context) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", console.Socket)
		}}
	if term {
		s.at(os.Stdin)
	}
	os.Exit(s.run())
}

// at makes f the terminal of the session.
func (s *session) at(f *os.File) {
	s.echoOff = func() (func(), error) { return cli.TakeTerminal(func() (func(), error) { return cli.EchoOff(f) }) }
	s.raw = func() (func(), error) { return cli.TakeTerminal(func() (func(), error) { return cli.RawMode(f) }) }
	s.flush = func() { cli.FlushInput(f) }
	s.pending = func() int { return cli.PendingInput(f) }
}

func end() {
	if cli.IsTerminal(os.Stdout) {
		_, _ = io.WriteString(os.Stdout, marksOff)
	}
	cli.RestoreTerminal()
	os.Exit(1)
}

// interrupts gives a context that Ctrl-C ends.
func interrupts() (context.Context, func()) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT)
}

type session struct {
	how
	in                *bufio.Reader
	out               io.Writer
	term              bool          // the input is a terminal: somebody can answer
	calm, short, long time.Duration // cli.Calm, cli.AnswerCalm and cli.LongPaste
	asked             bool          // the command asked for something: the next line may be the rest of what was pasted
	echoOff           func() (func(), error)
	raw               func() (func(), error)
	flush             func()     // throws away what the terminal has received
	pending           func() int // how much that is
	interrupted       func() (context.Context, func())
	dial              func(ctx context.Context) (net.Conn, error)
	nics              func() ([]installer.NIC, error)

	name string
	role auth.Role
}

func (s *session) say(format string, a ...any) { _, _ = fmt.Fprintf(s.out, format+"\n", a...) }

// ask sends a request and shows the answer. A command that ends with the login ends with Ctrl-C too.
func (s *session) ask(q console.Request, who func(console.Reply)) int {
	q.Key, q.Installer, q.Source = s.key, s.installer, s.source
	ctx, stop := s.interrupted()
	defer stop()
	c, err := s.dial(ctx)
	if err != nil {
		s.say("The console service of this SBC does not answer. Try again; if it stays so, switch the SBC off and on.")
		return 1
	}
	defer func() { _ = c.Close() }()
	done := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer done()
	if err := json.NewEncoder(c).Encode(q); err != nil { //nolint:gosec // the secret goes to the helper over a socket that nobody else can read
		s.say("The command did not reach the SBC.")
		return 1
	}
	d := json.NewDecoder(c)
	for {
		var r console.Reply
		if err := d.Decode(&r); err != nil {
			if ctx.Err() != nil {
				s.say("Stopped. A command that changes the SBC goes on to its end.")
				return 130
			}
			s.say("The connection to the console service was lost. A command that changes the SBC goes on to its end.")
			return 1
		}
		switch {
		case r.End:
			return r.Code
		case r.Name != "" && who != nil:
			who(r)
		default:
			if _, err := io.WriteString(s.out, console.Clean(r.Text)); err != nil {
				return 1 // nobody reads it any more: the connection ends, and with it what shows something
			}
		}
	}
}

func (s *session) run() int {
	if s.check {
		return s.ask(console.Request{Check: true}, nil)
	}
	test := false
	code := s.ask(console.Request{Who: true}, func(r console.Reply) { s.name, s.role, test = r.Name, auth.Role(r.Role), r.Test })
	if s.name == "" {
		if code == 0 {
			code = 1
		}
		return code
	}
	warn := func() {
		if test {
			_, _ = fmt.Fprintln(os.Stderr, "*** TEST SYSTEM: it has a root login. It must never carry real calls. ***")
		}
	}
	if s.once {
		warn()
		return s.line(s.command)
	}
	if !s.term {
		s.say("There is no terminal: give one command, like ssh %s@SBC show status", "osbcadmin")
		return 1
	}
	warn()
	s.say("OSBC console. You are %s (%s). help shows the commands, exit ends the login.", console.CleanLine(s.name, 64), console.CleanLine(string(s.role), 20))
	hist, err := cli.LoadHistory("", 200) // in memory only
	if err != nil {
		return 1
	}
	ed := &cli.Editor{In: s.in, Out: s.out, History: hist, Complete: func(b string) (int, []string) { return console.Complete(b, s.role) },
		Width: func() int { return cli.TerminalWidth(os.Stdin) }, Raw: func() (func(), error) { return cli.RawMode(os.Stdin) },
		Flush: func() { cli.FlushInput(os.Stdin) }, Pending: func() int { return cli.PendingInput(os.Stdin) }}
	for {
		l, err := ed.ReadLine("osbc> ")
		if errors.Is(err, cli.ErrLineTooLong) {
			s.say("%v", err)
			continue
		}
		if err != nil {
			return 0
		}
		if strings.TrimSpace(l) == "" {
			continue
		}
		if l = strings.TrimSpace(l); l == "exit" || l == "quit" || l == "logout" {
			return 0
		}
		s.asked = false
		if s.line(l) == exitEnded {
			return 1
		}
		ed.Distrust = ed.Distrust || s.asked
	}
}

const exitEnded = 4 // of the helper: the right to the console is gone

func (s *session) line(l string) int {
	if w := strings.Fields(l); len(w) > 0 && w[0] == "help" {
		s.help(w[1:])
		return 0
	}
	call, err := console.Parse(l)
	if err != nil {
		var ue *console.UsageError
		s.say("%s", console.CleanLine(err.Error(), 500))
		// the audit log has every refused line; not its words, which can be a password in the wrong place
		q := console.Request{Refused: true}
		if errors.As(err, &ue) && ue.Command != nil {
			q.Words = strings.Fields(ue.Command.Name)
		}
		if code := s.ask(q, nil); code == exitEnded {
			return code
		}
		return 2
	}
	c := call.Command
	switch {
	case c.Name == "exit":
		return 0
	case !c.Allowed(s.role): // the helper says it, and records it
		return s.ask(console.Request{Words: strings.Fields(call.Words())}, nil)
	}
	q := console.Request{Words: strings.Fields(call.Words()), Confirmed: call.Confirmed}
	if c.Paste { // the text first: the question that follows is answered by a person, and not by what was behind the text
		if q.Paste, err = s.paste(c); err != nil {
			s.say("%v", err)
			return 1
		}
	}
	if c.Warning != "" && !call.Confirmed {
		s.warning(call)
		if !s.term {
			s.say("Nothing was done. Add the word confirm at the end to do it.")
			return 2
		}
		a, err := s.prompt("Go on? (y/n): ")
		if err == nil && s.settle(s.short) {
			s.say("%v", errBehind)
			return 1
		}
		if err != nil || (a != "y" && a != "yes") {
			s.say("Nothing was done.")
			return 1
		}
		q.Confirmed = true
	}
	if q.Secret, err = s.secret(c.Asks); err != nil {
		s.say("%v", err)
		return 1
	}
	if call.Args["anyway"] != "" {
		if q.Phrase, err = s.phrase(c); err != nil {
			s.say("%v", err)
			return 1
		}
	}
	return s.ask(q, nil)
}

// phrase asks for what allows a command to cut live audio. Nothing typed is a command without it, which is refused when it would cut any and says the phrase.
func (s *session) phrase(c *console.Command) (string, error) {
	if s.echoOff == nil {
		return "", errors.New("this command asks for something that is typed: use a terminal (ssh -t)")
	}
	if strings.HasPrefix(c.Name, "upgrade apply ") { // a forced upgrade: the risks come before the phrase, also when the warning was skipped with confirm
		s.say("%s", upgrade.ForceRisks())
		s.say("Press Enter to do nothing.")
	} else {
		s.say("If calls would lose their audio, or a ringing 911 call would be cut, type the phrase that the refusal named, between its quotation marks")
		s.say("(both: the one for the audio, then \"; \", then the one for the ringing call); otherwise press Enter.")
	}
	a, err := s.prompt("Phrase: ")
	if err == nil && s.settle(s.calm) {
		return "", errBehind
	}
	return a, err
}

func (s *session) warning(call console.Call) {
	s.say("%s", call.Command.Warning)
	if call.Command.Name == "service restart" {
		if v, ok := console.ServiceByName(call.Args["service"]); ok && v.Calls != "" {
			s.say("%s: %s.", v.What, v.Calls)
		}
	}
}

func (s *session) quiet() *cli.Quiet {
	return &cli.Quiet{In: s.in, Raw: s.raw, Flush: s.flush, Pending: s.pending}
}

// drop throws away what was typed or pasted before a question was asked: it is no answer to it.
func (s *session) drop() { s.quiet().Drop() }

// settle waits until nothing comes any more behind a text or an answer, throws away what does, and says whether there was anything. first is how long it looks when nothing comes.
func (s *session) settle(first time.Duration) bool {
	some, endless := s.quiet().Settle(first, s.calm, s.long)
	if endless {
		s.say("The text does not end: the login does.")
		end()
	}
	return some
}

var errBehind = errors.New("something came behind the answer, or the terminal cannot be watched: nothing was done")

func (s *session) prompt(p string) (string, error) {
	s.asked = true
	s.drop()
	_, _ = io.WriteString(s.out, p)
	l, err := cli.ReadAnswer(s.in)
	return strings.TrimSpace(l), err
}

// secret asks for what must not be on the line.
func (s *session) secret(a console.Asks) (string, error) {
	if a == console.AskNothing {
		return "", nil
	}
	if s.echoOff == nil {
		return "", errors.New("this command asks for something that is typed: use a terminal (ssh -t)")
	}
	if a == console.AskTakeover {
		s.say("Type the sentence " + ha.TakeoverPhrase + " to go on.")
		a, err := s.prompt("Sentence: ")
		if err == nil && s.settle(s.calm) {
			return "", errBehind
		}
		return a, err
	}
	if a == console.AskSwitchover {
		s.say("Type the phrase that the refusal of ha switchover named, between its quotation marks.")
		a, err := s.prompt("Phrase: ")
		if err == nil && s.settle(s.calm) {
			return "", errBehind
		}
		return a, err
	}
	if a == console.AskRelease {
		s.say("Type %s to go on; for a session that media sessions marks EMERGENCY type %s.", relay.ConfirmRelease, relay.ConfirmReleaseEmergency)
		a, err := s.prompt("Phrase: ")
		if err == nil && s.settle(s.calm) {
			return "", errBehind
		}
		return a, err
	}
	s.asked = true
	hidden := func(p string) (string, error) {
		back, err := s.echoOff()
		if err != nil {
			return "", errors.New("the terminal would show it: nothing was done")
		}
		defer func() { back(); s.say("") }()
		s.drop()
		_, _ = io.WriteString(s.out, p)
		l, err := cli.ReadAnswer(s.in)
		if err == nil && (l == "" || len(l) > console.MaxSecret) {
			err = errors.New("nothing was typed, or too much")
		}
		return l, err
	}
	what := map[console.Asks]string{console.AskNewPassword: "New password", console.AskNewPhrase: "Passphrase for the backup", console.AskPhrase: "Passphrase of the backup", console.AskKey: "Key of the pair"}[a]
	one, err := hidden(what + " (not shown): ")
	if err == nil && (a == console.AskNewPassword || a == console.AskNewPhrase) {
		var two string
		if two, err = hidden("The same again: "); err == nil && one != two {
			err = errors.New("the two are not the same: nothing was done")
		}
	}
	if s.settle(s.calm) && err == nil { // a pasted text whose first line was taken as the secret
		err = errors.New("more than one line came, or the terminal cannot be watched: nothing was done")
	}
	if err != nil {
		return "", err
	}
	return one, nil
}

// A terminal that is asked to marks where a pasted text begins and ends. The local screen does not, and shows nothing of the question.
const (
	marksOn, marksOff    = "\x1b[?2004h", "\x1b[?2004l"
	pasteBegin, pasteEnd = "\x1b[200~", "\x1b[201~"
)

// marks follows them through the lines of a text.
type marks struct {
	in, ended bool
	behind    bool // something was typed behind the end of a paste that is not the dot
}

// strip gives the part of the line that belongs to the text. After the end of a paste that is only another paste, or the dot.
func (m *marks) strip(l string) string {
	var out strings.Builder
	for {
		mark := pasteBegin
		if m.in {
			mark = pasteEnd
		}
		part, rest, found := strings.Cut(l, mark)
		if !m.in && m.ended && strings.TrimSpace(part) != "" && (part != "." || found || out.Len() > 0) {
			m.behind = true
		}
		out.WriteString(part)
		if !found {
			return out.String()
		}
		m.ended = m.ended || m.in
		m.in = !m.in
		l = rest
	}
}

// toMark reads up to the end of the paste, however slowly it comes, and says whether there was any text.
func (s *session) toMark() (some bool) {
	if s.raw != nil { // the mark has no line end
		back, err := s.raw()
		if err != nil {
			return true // the mark would not be seen: what comes is thrown away
		}
		defer back()
	}
	last := ""
	for {
		b, err := s.in.ReadByte()
		if err != nil {
			return true
		}
		if b == 3 { // Ctrl-C, as everywhere else at a text: a mark that got lost must not keep the terminal
			end()
		}
		last += string(rune(b))
		if strings.HasSuffix(last, pasteEnd) {
			return some || strings.TrimSpace(strings.TrimSuffix(last, pasteEnd)) != ""
		}
		if n := len(last) - len(pasteEnd); n > 0 {
			some = some || strings.TrimSpace(last[:n]) != ""
			last = last[n:]
		}
	}
}

// paste reads a text: from a terminal up to a line with only a dot, otherwise all of the input (ssh host COMMAND < FILE).
func (s *session) paste(c *console.Command) (text string, err error) {
	var m marks
	if c.Name == "console key add" {
		defer func() {
			if err == nil {
				err = s.showKey(text)
			}
		}()
	}
	if s.term {
		s.asked = true
		if c.Name != "setup" {
			_, _ = io.WriteString(s.out, marksOn)
			defer func() { _, _ = io.WriteString(s.out, marksOff) }()
		}
		defer func() { // whatever comes behind the text, or behind a mistake in it, is no command
			late := m.in && s.toMark()
			if late = s.settle(s.calm) || late || m.behind; late && err == nil {
				text, err = "", errors.New("something came behind the end of the text (the line with a dot): it was not read, and nothing was done")
			}
		}()
	}
	if c.Name == "setup" {
		return s.setup()
	}
	if s.term {
		s.say("Paste the text, then type a line with only a dot (.)")
	}
	var b strings.Builder
	for {
		l, err := cli.ReadLine(s.in)
		if s.term {
			l = m.strip(strings.TrimLeft(l, "\x00")) // of a terminal that sends CR NUL for Enter
			if err == nil && (l == "." || m.behind) {
				break
			}
			if err == nil && l == "" && m.ended && !m.in {
				continue // the line end behind a paste
			}
		}
		if b.Len()+len(l) > console.MaxPaste {
			return "", errors.New("the text is too long: nothing was done")
		}
		b.WriteString(l + "\n")
		if errors.Is(err, io.EOF) && !s.term {
			break
		}
		if err != nil {
			return "", errors.New("the text did not end: nothing was done")
		}
	}
	if strings.TrimSpace(b.String()) == "" {
		return "", errors.New("there was no text: nothing was done")
	}
	return b.String(), nil
}

// showKey says which key was pasted, before the question whether to take it.
func (s *session) showKey(text string) error {
	k, err := sshkey.Parse(strings.TrimSpace(text))
	if err != nil {
		return err
	}
	s.say("%s %s %s", k.Type, k.Fingerprint(), sshkey.CleanComment(k.Comment))
	return nil
}

// setup asks the questions of the installation.
func (s *session) setup() (string, error) {
	if !s.term {
		return "", errors.New("this command asks questions: use a terminal (ssh -t)")
	}
	nics, err := s.nics()
	if err != nil {
		return "", errors.New("the network ports of this machine cannot be read")
	}
	c := installer.NewConsole(s.in, s.out)
	c.EchoOff, c.Quiet = s.echoOff, s.quiet()
	a, err := installer.AskSetup(c, nics)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(a) //nolint:gosec // it goes to the helper over the socket, which nobody else can read
	return string(b), err
}

func (s *session) help(words []string) {
	name := strings.Join(words, " ")
	if name == "" {
		s.say("Commands (help GROUP shows the commands of a group):")
		for _, c := range console.Table {
			if !strings.Contains(c.Name, " ") && c.Allowed(s.role) {
				s.say("  %-14s %s", c.Name, c.Help)
			}
		}
		for _, g := range console.Groups {
			if slices.ContainsFunc(console.Table, func(c *console.Command) bool { return strings.HasPrefix(c.Name, g.Name+" ") && c.Allowed(s.role) }) {
				s.say("  %-14s %s", g.Name, g.What)
			}
		}
		s.say("Tab completes a word. Ctrl-C stops what shows or measures something.")
		return
	}
	found := false
	for _, c := range console.Table {
		if c.Allowed(s.role) && (c.Name == name || strings.HasPrefix(c.Name, name+" ")) {
			found = true
			s.say("%s\n    %s", c.Usage(), c.Help)
			if c.Name == name && c.Warning != "" {
				s.say("    It asks first. %s", c.Warning)
			}
		}
	}
	if !found {
		s.say("There is no such command for the role %s.", s.role)
	}
}
