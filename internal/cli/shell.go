// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ErrExit is what Exec returns for exit and quit at the top level: the caller ends.
var ErrExit = errors.New("exit")

// Shell runs commands against the API, in modes: the top level (show, users, tokens, login) and the configuration mode (edit the candidate,
// diff, commit, confirm, rollback). The same commands run from a terminal, a script or the command line.
type Shell struct {
	Client      *Client
	Out, Err    io.Writer
	In          *bufio.Reader // the lines of a script or of the terminal; Run reads them
	Interactive bool
	// FlushInput throws away what the terminal has received and nobody has read (typed ahead or pasted); set with the Editor.
	FlushInput func()
	// Behind waits a moment at a terminal after an answer, throws away what comes, and says whether anything came: the rest of a text that was pasted is no command. nil: it is not
	// asked. first is how long nothing may come.
	Behind func(first time.Duration) bool
	// Editor, when set, reads the commands at a terminal (editing keys, history, completion) and draws the prompt itself; without it the shell
	// prints the prompt and reads plain lines.
	Editor      LineReader
	JSON        bool // show prints the answers of the API as JSON
	Server      string
	SessionPath string // where login keeps the token; empty keeps nothing
	// Password asks for a password without showing it.
	Password func(prompt string) (string, error)

	cfg *editor // the configuration mode, nil at the top level

	apiOps      []apiOp           // the generated `api` tree, loaded from the server's OpenAPI document (nil until then)
	apiWithheld map[string]string // the operations of the document that are not offered, and why

	mu     sync.Mutex
	cancel context.CancelFunc // of the command that is running, for Interrupt
}

// editor is the candidate being edited in the configuration mode.
type editor struct {
	doc     map[string]any
	rev     int
	present bool // a candidate is stored on the server
	dirty   bool // the document differs from the stored candidate

	warnings []config.Warning // of the stored candidate
}

type command struct {
	words []string
	args  string
	help  string
	run   func(s *Shell, ctx context.Context, args []string, rest string) error
	full  bool // never run from an abbreviation (a generated command that writes)
}

// destructiveCommands restart the signalling service, drop data or change who can get in: they are never run from an abbreviation, because
// a typo or a wrong recall from the history must not drop calls on an emergency system.
var destructiveCommands = map[string]bool{
	"commit": true, "rollback": true, "discard": true, "load running": true,
	"media release": true, "config import": true, "user delete": true, "user role": true, "user reset": true, "token revoke": true, "license ack-clock": true,
}

func (c command) destructive() bool { return c.full || destructiveCommands[strings.Join(c.words, " ")] }

// Prompt is the prompt of the current mode.
func (s *Shell) Prompt() string {
	if s.cfg != nil {
		if s.cfg.dirty {
			return "osbc(config)* # "
		}
		return "osbc(config)# "
	}
	return "osbc# "
}

func (s *Shell) outf(format string, a ...any) { _, _ = fmt.Fprintf(s.Out, format, a...) }
func (s *Shell) outln(a ...any)               { _, _ = fmt.Fprintln(s.Out, a...) }

// Safe is safe for the caller that prints an error (the command line); safe removes what could move the cursor or forge a line on the terminal from a text the server sent.
func Safe(v any) string { return safe(v) }

// invisible says whether r is a character that shows nothing but changes what a text means or looks like: every format character (the zero-width
// characters, the left-to-right and right-to-left marks, the Arabic letter mark, the soft hyphen, the word joiner, the tag characters, the byte
// order mark), the grapheme joiner, the fillers and the variation selectors.
func invisible(r rune) bool {
	switch {
	case unicode.Is(unicode.Cf, r): // format characters: zero-width, marks, bidi controls, soft hyphen, word joiner, tags, BOM, ...
		return true
	case r == 0x034f, r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0: // the grapheme joiner and the fillers that show nothing
		return true
	}
	return (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) // variation selectors
}

func safe(v any) string {
	str := fmt.Sprint(v)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || invisible(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return '?'
		}
		return r
	}, str)
}

func (s *Shell) commands() []command {
	if s.cfg != nil {
		return []command{
			{[]string{"help"}, "[COMMAND...]", "list the commands", (*Shell).cmdHelp, false},
			{[]string{"show"}, "[PATH]", "the document being edited, or a part of it (listen.address, trunks[0], trunks[name=carrier-a].port)", (*Shell).cfgShow, false},
			{[]string{"set"}, "PATH VALUE", "set a value (5, true, \"text\", [..], {..} are JSON; anything else is text)", (*Shell).cfgSet, false},
			{[]string{"unset"}, "PATH", "remove a key or a list element", (*Shell).cfgUnset, false},
			{[]string{"append"}, "PATH VALUE", "add to a list (made when it is not there)", (*Shell).cfgAppend, false},
			{[]string{"save"}, "", "store the edits as the candidate (the server checks them)", (*Shell).cfgSave, false},
			{[]string{"diff"}, "", "what a commit would change (saves first)", (*Shell).cfgDiff, false},
			{[]string{"discard"}, "", "drop the candidate and the edits", (*Shell).cfgDiscard, false},
			{[]string{"load", "running"}, "", "start again from the running configuration", (*Shell).cfgLoadRunning, false},
			{[]string{"commit"}, "[confirm SECONDS]", "make it live (saves first); with confirm it reverts unless confirmed in time", (*Shell).cfgCommit, false},
			{[]string{"confirm"}, "", "keep a commit that waits for confirmation", (*Shell).cfgConfirm, false},
			{[]string{"rollback"}, "VERSION", "make an earlier version the running configuration", (*Shell).cfgRollback, false},
			{[]string{"versions"}, "", "the history", (*Shell).showVersions, false},
			{[]string{"exit"}, "", "leave the configuration mode (edits not saved are dropped)", (*Shell).cfgExit, false},
			{[]string{"end"}, "", "leave the configuration mode", (*Shell).cfgExit, false},
		}
	}
	return append(s.apiCommands(), []command{
		{[]string{"help"}, "[COMMAND...]", "list the commands, or those under a word", (*Shell).cmdHelp, false},
		{[]string{"login"}, "[USER]", "log in and keep the session", (*Shell).cmdLogin, false},
		{[]string{"logout"}, "", "end the session", (*Shell).cmdLogout, false},
		{[]string{"password"}, "", "change your password", (*Shell).cmdPassword, false},
		{[]string{"show", "whoami"}, "", "who you are and what you may do", (*Shell).showWhoami, false},
		{[]string{"show", "version"}, "", "the versions of this client and of the server, and where their source is offered (AGPL-3.0-only); needs no login", (*Shell).showVersion, false},
		{[]string{"show", "status"}, "", "version, time, license, audit forwarding", (*Shell).showStatus, false},
		{[]string{"show", "config", "running"}, "[PATH]", "the configuration that runs, or a part of it", (*Shell).showRunning, false},
		{[]string{"show", "config", "candidate"}, "[PATH]", "the stored candidate, or a part of it", (*Shell).showCandidate, false},
		{[]string{"show", "config", "diff"}, "", "what a commit would change", (*Shell).showDiff, false},
		{[]string{"show", "config", "versions"}, "", "the history of the running configuration", (*Shell).showVersions, false},
		{[]string{"show", "users"}, "", "the users", (*Shell).showUsers, false},
		{[]string{"show", "tokens"}, "", "the API tokens", (*Shell).showTokens, false},
		{[]string{"show", "alarms"}, "[HISTORY]", "the active alarms, and the newest HISTORY (default 5) that were cleared", (*Shell).showAlarms, false},
		{[]string{"show", "mib"}, "[NAME [CHANNEL]]", "the SNMP MIB modules, or one as text to save and load into a monitoring system; with CHANNEL as that SNMPv3 channel sends it", (*Shell).showMIB, false},
		{[]string{"show", "audit", "verify"}, "", "check the whole audit log", (*Shell).showAuditVerify, false},
		{[]string{"show", "audit"}, "[COUNT]", "the newest audit records", (*Shell).showAudit, false},
		{[]string{"user", "create"}, "NAME ROLE", "make a user (viewer, operator, auditor, admin); asks for the first password", (*Shell).userCreate, false},
		{[]string{"user", "role"}, "NAME ROLE", "change a user's role", (*Shell).userRole, false},
		{[]string{"user", "reset"}, "NAME", "set a new first password for a user", (*Shell).userReset, false},
		{[]string{"user", "delete"}, "NAME", "remove a user", (*Shell).userDelete, false},
		{[]string{"user", "key", "list"}, "NAME", "the SSH keys with which a user opens the console of the SBC", (*Shell).userKeyList, false},
		{[]string{"user", "key", "add"}, "NAME FILE [LABEL]", "give a user an SSH public key (the file that ends in .pub); asks for your password when it is your own account", (*Shell).userKeyAdd, false},
		{[]string{"user", "key", "remove"}, "NAME FINGERPRINT", "take an SSH key from a user; asks for your password when it is your own account", (*Shell).userKeyRemove, false},
		{[]string{"alarm", "ack"}, "NUMBER", "say that you have seen an active alarm (it stays active until its condition goes)", (*Shell).alarmAck, false},
		{[]string{"token", "create"}, "NAME ROLE HOURS", "make an API token (shown once)", (*Shell).tokenCreate, false},
		{[]string{"token", "revoke"}, "ID", "end an API token", (*Shell).tokenRevoke, false},
		{[]string{"license", "ack-clock"}, "", "say that the system clock is right after a rollback was found (an administrator only; check the clock first)", (*Shell).licenseAckClock, false},
		{[]string{"config", "export"}, "FILE|- [running|candidate] [SECTIONS]", "write the configuration to a new file as a versioned document (SECTIONS: trunks,routes ...)", (*Shell).cmdExport, false},
		{[]string{"config", "import"}, "FILE [dry-run] [host-bound]", "load a document into the candidate (dry-run only shows the change; host-bound also takes listen and rtpengine)", (*Shell).cmdImport, false},
		{[]string{"support", "list"}, "", "what an encrypted support bundle holds, and what it never holds", (*Shell).supportList, false},
		{[]string{"support", "make"}, "[HOURS] [call-id ID] [note TEXT]", "make an encrypted support bundle of this node (the last HOURS, default 2; TEXT: what happened, when, what you expected) and wait for it", (*Shell).supportMake, false},
		{[]string{"support", "show"}, "", "the support bundle of this node and its SHA-256", (*Shell).supportShow, false},
		{[]string{"support", "download"}, "[FILE]", "write the finished bundle to a new file", (*Shell).supportDownload, false},
		{[]string{"support", "delete"}, "", "delete the bundle (it goes by itself after 24 hours)", (*Shell).supportDelete, false},
		{[]string{"media", "sessions"}, "", "the sessions of the media relay without a call that stay, with their ports", (*Shell).mediaSessions, false},
		{[]string{"media", "release"}, "CALL-ID", "release one of them: cuts its audio if it is in use (asks for the phrase)", (*Shell).mediaRelease, false},
		{[]string{"configure"}, "", "edit the candidate configuration", (*Shell).cmdConfigure, false},
		{[]string{"exit"}, "", "leave", func(*Shell, context.Context, []string, string) error { return ErrExit }, false},
		{[]string{"quit"}, "", "leave", func(*Shell, context.Context, []string, string) error { return ErrExit }, false},
	}...)
}

// match finds the command a line names: each typed word may be an unambiguous abbreviation of the command's word. Longer commands win
// (show audit verify before show audit).
func match(cmds []command, words []string) (*command, int, error) {
	var best *command
	bestN := 0
	ambiguous := false
	for i := range cmds {
		c := &cmds[i]
		if len(c.words) > len(words) {
			continue
		}
		ok := true
		for j, w := range c.words {
			typed := strings.ToLower(words[j])
			if j == 0 && w == "api" && typed != "api" && len(c.words) > 1 {
				// a generated command is never reached by a shortened first word: it could take a line meant for a built-in (a ack 3)
				ok = false
				break
			}
			if (c.destructive() && w != typed) || !strings.HasPrefix(w, typed) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		switch {
		case len(c.words) > bestN:
			best, bestN, ambiguous = c, len(c.words), false
		case len(c.words) == bestN && best != nil && strings.Join(best.words, " ") != strings.Join(c.words, " "):
			ambiguous = true
		}
	}
	if best == nil {
		for _, c := range cmds {
			if c.destructive() && len(words) >= len(c.words) && hasPrefixWords(c.words, words[:len(c.words)]) {
				return nil, 0, fmt.Errorf("%q must be typed in full: it %s", strings.Join(words[:len(c.words)], " "), consequence(c))
			}
		}
		for _, c := range cmds {
			if hasPrefixWords(c.words, words) {
				return nil, 0, fmt.Errorf("%q is not a whole command: `? %s` lists what can follow", strings.Join(words, " "), strings.Join(words, " "))
			}
		}
		return nil, 0, fmt.Errorf("unknown command %q (? lists the commands)", strings.Join(words, " "))
	}
	if ambiguous {
		return nil, 0, fmt.Errorf("%q is ambiguous: type more of it", strings.Join(words[:bestN], " "))
	}
	return best, bestN, nil
}

// Interrupt cancels the command that is running (the request in flight) and says whether there was one; the shell goes on.
func (s *Shell) Interrupt() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel == nil {
		return false
	}
	s.cancel()
	return true
}

// Exec runs one command line. A line that is empty or starts with # is nothing; ? is help.
func (s *Shell) Exec(parent context.Context, line string) error {
	ctx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
		cancel()
	}()
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}
	if line == "?" {
		line = "help"
	} else if strings.HasSuffix(line, " ?") {
		line = "help " + strings.TrimSuffix(line, " ?")
	}
	words := strings.Fields(line)
	if s.cfg == nil && s.apiOps == nil && wantsAPI(words) {
		if err := s.loadAPI(ctx); err != nil {
			return err
		}
	}
	c, n, err := match(s.commands(), words)
	if err != nil {
		return err
	}
	// the rest of the line as it was typed, after the words of the command: values may hold spaces
	rest := line
	for i := 0; i < n; i++ {
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), words[i]))
	}
	return c.run(s, ctx, words[n:], rest)
}

// Run reads lines from In until the end or an exit, running each one. Errors are printed; with stopOnError the first one ends the run and is
// returned (a script must not go on after a failure).
func (s *Shell) Run(ctx context.Context, stopOnError bool) error {
	for {
		var line string
		var err error
		if s.Interactive && s.Editor != nil {
			line, err = s.Editor.ReadLine(s.Prompt())
		} else {
			if s.Interactive {
				_, _ = fmt.Fprint(s.Out, s.Prompt())
			}
			line, err = ReadLine(s.In)
		}
		if errors.Is(err, ErrLineTooLong) {
			_, _ = fmt.Fprintln(s.Err, "error:", err)
			if stopOnError {
				return err
			}
			continue
		}
		if line != "" || err == nil {
			if xerr := s.Exec(ctx, line); xerr != nil {
				if errors.Is(xerr, ErrExit) {
					return nil
				}
				_, _ = fmt.Fprintln(s.Err, "error:", safe(xerr))
				if stopOnError {
					return xerr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// ---- help ----------------------------------------------------------------------------------------

func (s *Shell) cmdHelp(_ context.Context, args []string, _ string) error {
	cmds := s.commands()
	sort.SliceStable(cmds, func(i, j int) bool { return strings.Join(cmds[i].words, " ") < strings.Join(cmds[j].words, " ") })
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	n := 0
	for _, c := range cmds {
		if len(args) > 0 && !hasPrefixWords(c.words, args) {
			continue
		}
		_, _ = fmt.Fprintf(w, "  %s %s\t%s\n", strings.Join(c.words, " "), c.args, c.help)
		n++
	}
	_ = w.Flush()
	if n == 0 {
		return fmt.Errorf("no command begins with %q", strings.Join(args, " "))
	}
	s.outln("Words may be shortened while they are not ambiguous (sh st). Paths: listen.address, trunks[0].host, trunks[name=carrier-a].port.")
	return nil
}

func hasPrefixWords(words, prefix []string) bool {
	if len(prefix) > len(words) {
		return false
	}
	for i, p := range prefix {
		if !strings.HasPrefix(words[i], strings.ToLower(p)) {
			return false
		}
	}
	return true
}

// ---- helpers -------------------------------------------------------------------------------------

func usage(args []string, n int, text string) error {
	if len(args) != n {
		return fmt.Errorf("usage: %s", text)
	}
	return nil
}

// get fetches path into out and returns the body as it came.
func (s *Shell) get(ctx context.Context, path string, out any) ([]byte, error) {
	var raw []byte
	if err := s.Client.Do(ctx, "GET", path, nil, out, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func (s *Shell) printJSON(v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintln(s.Err, "error:", err)
		return
	}
	s.outln(escapeControls(string(b)))
}

// escapeControls writes the characters encoding/json leaves raw (DEL, the C1 controls, among them the 8-bit CSI, and the characters that
// reverse the direction of text) as \uXXXX: still the same JSON, and nothing a terminal acts on.
func escapeControls(t string) string {
	var b strings.Builder
	for _, r := range t {
		if r != '\n' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || invisible(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// printRaw prints an answer of the API as indented JSON, numbers as they were written.
func (s *Shell) printRaw(raw []byte) {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&v) == nil {
		s.printJSON(v)
		return
	}
	s.outln(safe(string(raw)))
}

func parseInt(text string, lo, hi int, what string) (int, error) {
	n, err := strconv.Atoi(text)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s is a number from %d to %d", what, lo, hi)
	}
	return n, nil
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05Z")
}

var errBehind = errors.New("something came behind the answer, or the terminal cannot be watched: cancelled")

// behind refuses an answer that did not come alone. What comes later than this looks is for distrust.
func (s *Shell) behind(first time.Duration) error {
	if s.Interactive && s.Behind != nil && s.Behind(first) {
		return errBehind
	}
	return nil
}

// distrust is for every question: the next line at the prompt may be the rest of what was pasted into it.
func (s *Shell) distrust() {
	if e, ok := s.Editor.(*Editor); ok {
		e.Distrust = true
	}
}

// lastPassword asks for the password behind which the command asks for nothing more.
func (s *Shell) lastPassword(prompt string) (string, error) {
	s.distrust()
	pw, err := s.Password(prompt)
	if berr := s.behind(Calm); err == nil {
		err = berr
	}
	if err != nil {
		return "", err
	}
	return pw, nil
}

// readPasswordTwice asks for a new password and its confirmation.
func (s *Shell) readPasswordTwice(prompt string) (string, error) {
	s.distrust()
	a, err := s.Password(prompt)
	if err != nil {
		return "", err
	}
	b, err := s.lastPassword("Again: ")
	if err != nil {
		return "", err
	}
	if a != b {
		return "", errors.New("the two passwords differ")
	}
	return a, nil
}

// consequence says why a destructive command is spelled out.
func consequence(c command) string {
	if len(c.words) > 1 && c.words[0] == "api" {
		return "writes to the server"
	}
	switch strings.Join(c.words, " ") {
	case "commit", "rollback":
		return "can restart the signalling service, which cuts the calls that are being set up"
	case "discard", "load running":
		return "drops the edits"
	case "config import":
		return "replaces what the document names in the stored candidate"
	}
	return "changes who can get in"
}

// maxLine bounds a line read from a terminal, a script or standard input.
const maxLine = 64 << 10

// ErrLineTooLong is a line over maxLine; the rest of it is skipped.
var ErrLineTooLong = errors.New("a line is too long (more than 64 KiB) and was skipped")

// ReadLine reads one line (without its line break) without ever holding more than maxLine bytes. At the end of the input it returns what
// is left and io.EOF.
func ReadLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(buf)+len(part) > maxLine {
			for errors.Is(err, bufio.ErrBufferFull) { // skip the rest of the line
				_, err = r.ReadSlice('\n')
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			return "", ErrLineTooLong
		}
		buf = append(buf, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return strings.TrimRight(string(buf), "\r\n"), err
	}
}

// allowAudio makes a request that the service refuses while it would cut live audio (audio_at_risk); at a terminal the phrase that the refusal names is asked for
// and the request made again. A script is only told: nothing types it for a person.
func (s *Shell) allowAudio(do func(phrase string) error) error {
	return s.allowPhrase("audio_at_risk", do)
}

// allowCuts is allowAudio for a change of the configuration, which is also refused while it would cut a 911 call that is still ringing (ringing_911). Each phrase
// is asked for when its refusal comes, and sent from then on.
func (s *Shell) allowCuts(do func(audio, ringing string) error) error {
	var audio string
	return s.allowPhrase("ringing_911", func(ringing string) error {
		if audio != "" { // typed already: sent with the next try, and asked for again only if it no longer covers what would be lost
			err := do(audio, ringing)
			var refused *APIError
			if !errors.As(err, &refused) || refused.Code != "audio_at_risk" {
				return err
			}
		}
		return s.allowAudio(func(phrase string) error {
			audio = phrase
			return do(phrase, ringing)
		})
	})
}

// allowPhrase makes a request, and when it is refused with this code asks for the phrase that the refusal names, and makes it again.
func (s *Shell) allowPhrase(code string, do func(phrase string) error) error {
	err := do("")
	var refused *APIError
	if !s.Interactive || !errors.As(err, &refused) || refused.Code != code {
		return err
	}
	s.outln(safe(refused.Message))
	s.distrust()
	if s.Editor != nil { // as for confirm: only what is typed now answers
		if s.In != nil {
			_, _ = s.In.Discard(s.In.Buffered())
		}
		if s.FlushInput != nil {
			s.FlushInput()
		}
	}
	_, _ = fmt.Fprint(s.Out, "Type the phrase to go on: ")
	line, rerr := ReadAnswer(s.In)
	if rerr != nil && line == "" {
		s.outln()
		return errors.New("cancelled")
	}
	if err := s.behind(AnswerCalm); err != nil {
		return err
	}
	if line = strings.TrimSpace(line); line == "" {
		return errors.New("cancelled")
	}
	return do(line)
}

// confirm asks before something that cannot be undone, at a terminal; a script or a one-shot command has decided already.
func (s *Shell) confirm(question string) error {
	if !s.Interactive {
		return nil
	}
	s.distrust()
	if s.Editor != nil {
		// what was typed ahead, or pasted after the command, was not typed in answer to this question: it is thrown away, and the answer is
		// typed with the terminal's echo on, where it can be seen
		if s.In != nil {
			_, _ = s.In.Discard(s.In.Buffered())
		}
		if s.FlushInput != nil {
			s.FlushInput()
		}
	}
	_, _ = fmt.Fprint(s.Out, question+" Type yes to go on: ")
	line, err := ReadAnswer(s.In)
	if err != nil && line == "" {
		s.outln()
		return errors.New("cancelled")
	}
	if err := s.behind(AnswerCalm); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(line), "yes") {
		return errors.New("cancelled")
	}
	return nil
}
