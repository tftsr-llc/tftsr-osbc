// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

const (
	pasteStart = esc + "[200~"
	pasteEnd   = esc + "[201~"
)

// Bracketed paste: the terminal marks what was pasted, and what is between the marks is text and nothing else.
func TestPastedTextIsTextAndNeverKeys(t *testing.T) {
	complete := completeFrom("status")
	h, _ := LoadHistory("", 10)
	_ = h.Add("show whoami")
	cases := map[string]struct{ keys, want string }{
		"tab is not completion":                  {pasteStart + "sh\tst" + pasteEnd + "\r", "shst"},
		"an escape in a paste proves it hostile": {pasteStart + "a" + esc + "[A" + "b" + pasteEnd + "\r", ""},
		"controls in a paste prove it hostile":   {pasteStart + "ab\x01\x05\x0b\x15\x17\x10\x0ec" + pasteEnd + "\r", ""},
		"only the first line of a paste is kept": {pasteStart + "commit\nyes\n" + pasteEnd + "\r", "commit"},
		"carriage returns too":                   {pasteStart + "a\rb\r\nc" + pasteEnd + "\r", "a"},
		"a trailing line break adds nothing":     {pasteStart + "show status\n" + pasteEnd + "\r", "show status"},
		"keys typed after it go on from it":      {pasteStart + "ab\ncd" + pasteEnd + "x\r", "abx"},
		"invisible text is dropped":              {pasteStart + "a\u202eb\u200bc" + pasteEnd + "\r", "abc"},
		"keys work again after the paste":        {pasteStart + "ab" + pasteEnd + "\x7fc\r", "ac"},
		"a paste then Enter then nothing":        {pasteStart + "show status" + pasteEnd + "\r", "show status"},
	}
	for name, c := range cases {
		hh, _ := LoadHistory("", 10)
		_ = hh.Add("show whoami")
		// the paste arrives whole; what follows its end mark is the user's own typing, a second later
		i := strings.Index(c.keys, pasteEnd) + len(pasteEnd)
		chunks := []string{c.keys[:i]}
		for _, r := range c.keys[i:] { // what the user types after it: a key at a time
			chunks = append(chunks, string(r))
		}
		if line, _, err := chunkKeys(t, chunks, 2*time.Second, complete, hh); line != c.want || err != nil {
			t.Errorf("%s: got %q %v, want %q", name, line, err, c.want)
		}
	}
	if len(h.Items()) != 1 {
		t.Error("the shared history changed")
	}
	// the paste markers are not echoed, and the terminal is asked for them
	var out bytes.Buffer
	restores := 0
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{calm: true, In: bufio.NewReader(&steppedReader{r: &chunkReader{chunks: []string{pasteStart + "ab" + pasteEnd, "\r"}}, clk: clk, step: time.Second}), Out: &out,
		Width: func() int { return 80 }, now: clk.now, Raw: func() (func(), error) { return func() { restores++ }, nil }}
	if line, err := e.ReadLine("> "); line != "ab" || err != nil {
		t.Fatalf("%q %v", line, err)
	}
	got := out.String()
	if !strings.Contains(got, esc+"[?2004h") || !strings.Contains(got, esc+"[?2004l") || strings.Index(got, "2004h") > strings.Index(got, "2004l") {
		t.Errorf("bracketed paste is switched on and off: %q", got)
	}
	if strings.Contains(got, "200~") || strings.Contains(got, "201~") {
		t.Errorf("a marker was echoed: %q", got)
	}
}

func TestAPasteWithoutMarkersCannotDriveTheEditor(t *testing.T) {
	complete := completeFrom("status", "whoami")
	h, _ := LoadHistory("", 10)
	_ = h.Add("show whoami")
	// a terminal that does not mark pastes sends keys in a burst: the single-key controls and Tab do nothing then, and the Enter that is pressed
	// afterwards (a pause later) runs the text that is there
	for name, c := range map[string]struct{ keys, want string }{
		"tab":          {"sh\tst\tabc", "shstabc"},
		"ctrl-a":       {"b\x01a", "ba"},
		"ctrl-p":       {"x\x10y", "xy"},
		"ctrl-u":       {"abc\x15d", "abcd"},
		"ctrl-w and k": {"abc\x17\x0bd", "abcd"},
		"text is text": {"show status", "show status"},
		"arrows stay":  {"ac" + left + "b", "abc"},
	} {
		if line, _, _ := chunkKeys(t, []string{c.keys, "\r"}, 300*time.Millisecond, complete, h); line != c.want {
			t.Errorf("%s: got %q, want %q", name, line, c.want)
		}
	}
	// the same keys typed one at a time do their work
	if line, _, _ := typeKeys(t, "b\x01a\r", complete, h); line != "ab" {
		t.Errorf("typed: %q", line)
	}
}

func TestCtrlCClearsTheLineAndNothingRunsOnTheNextEnter(t *testing.T) {
	line, drawn, err := typeKeys(t, "discard\x03\r", nil, nil)
	if line != "" || err != nil {
		t.Errorf("Ctrl-C then Enter must not run what was typed: %q %v", line, err)
	}
	if !strings.Contains(drawn, "^C\r\n") {
		t.Errorf("^C is shown: %q", drawn)
	}
	if line, _, _ := typeKeys(t, "abc\x03def\r", nil, nil); line != "def" {
		t.Errorf("the line goes on from a clean prompt: %q", line)
	}
	// Ctrl-Z and Ctrl-\ are keys now (the terminal's signal keys are off while editing): they are dropped
	if line, _, _ := typeKeys(t, "a\x1ab\x1cc\r", nil, nil); line != "abc" {
		t.Errorf("%q", line)
	}
}

func TestEscapeSequencesAreParsedStrictly(t *testing.T) {
	cases := map[string]struct{ keys, want string }{
		"a sequence ended by Enter lets Enter through": {"abc" + esc + "[1\rz", "abc"},
		"a lone escape does not eat Enter":             {"abc" + esc + "\r", "abc"},
		"alt and a letter: the letter is typed":        {"a" + esc + "bc\r", "abc"},
		"an OSC is dropped to its bell":                {"x" + esc + "]0;evil\x07y\r", "xy"},
		"an OSC is dropped to its terminator":          {"x" + esc + "]0;evil" + esc + "\\y\r", "xy"},
		"a DCS is dropped":                             {"x" + esc + "Pevil" + esc + "\\y\r", "xy"},
		"an APC is dropped":                            {"x" + esc + "_evil\x07y\r", "xy"},
		"a PM is dropped":                              {"x" + esc + "^evil\x07y\r", "xy"},
		"an unknown CSI is dropped":                    {"x" + esc + "[38;5;196mz\r", "xz"},
		"a CSI with intermediates":                     {"x" + esc + "[1 qz\r", "xz"},
		"an SS3 with a letter that means nothing":      {"x" + esc + "OZy\r", "xy"},
		"too many parameters still end":                {"x" + esc + "[" + strings.Repeat("1;", 500) + "mz\r", "xz"},
	}
	for name, c := range cases {
		line, drawn, err := typeKeys(t, c.keys, nil, nil)
		if line != c.want || err != nil {
			t.Errorf("%s: got %q %v, want %q", name, line, err, c.want)
		}
		if strings.Contains(drawn, "evil") {
			t.Errorf("%s: the body of a sequence was drawn: %q", name, drawn)
		}
	}
	// the key after an aborted sequence is read as the next line's first key
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	in := bufio.NewReader(&steppedReader{r: iotest.OneByteReader(strings.NewReader("abc" + esc + "[1\rshow status\r")), clk: clk, step: time.Second})
	e := &Editor{calm: true, In: in, Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	a, _ := e.ReadLine("> ")
	b, _ := e.ReadLine("> ")
	if a != "abc" || b != "show status" {
		t.Errorf("%q %q", a, b)
	}
	// an OSC that never ends does not hold the editor for more than its cap
	long := "x" + esc + "]0;" + strings.Repeat("a", 100000) + "\r"
	if _, _, err := pasteKeys(t, long, nil, nil); err == nil || errors.Is(err, ErrLineTooLong) {
		// the rest of the body is text; the line is cut short by the end of the input, which gives no line
		t.Logf("long OSC: %v", err)
	}
}

func TestWideAndCombiningAndFormatCharactersAreNotTypable(t *testing.T) {
	for name, r := range map[string]string{
		"cjk": "日", "hangul": "한", "emoji": "😀", "fullwidth": "Ａ", "combining acute": "\u0301", "combining grapheme joiner": "\u034f",
		"soft hyphen": "\u00ad", "word joiner": "\u2060", "invisible times": "\u2062", "mongolian vowel separator": "\u180e",
		"hangul filler": "\u3164", "halfwidth hangul filler": "\uffa0", "variation selector": "\ufe0f", "interlinear annotation": "\ufff9",
		"tag a": "\U000e0041", "tag cancel": "\U000e007f", "ltr mark": "\u200e", "arabic letter mark": "\u061c", "bom": "\ufeff",
		"line separator": "\u2028", "c1 control": "\u009b", "private use": "\ue000",
		"no-break space": "\u00a0", "em space": "\u2003", "thin space": "\u2009", "ideographic space": "\u3000", "paragraph separator": "\u2029",
	} {
		if line, _, _ := typeKeys(t, "a"+r+"b\r", nil, nil); line != "ab" {
			t.Errorf("%s: %q", name, line)
		}
	}
	if line, _, _ := typeKeys(t, "é ñ ü ß ø å €\r", nil, nil); line != "é ñ ü ß ø å €" {
		t.Errorf("Latin text is kept: %q", line)
	}
}

func TestTheShellsInvisibleCharactersAreTheSameSet(t *testing.T) {
	for _, r := range []rune{0x00ad, 0x034f, 0x2060, 0x2064, 0x180e, 0x3164, 0xffa0, 0xfff9, 0xfffb, 0xe0001, 0xe0041, 0xe007f, 0xfe0f, 0x200b, 0xfeff} {
		if got := Safe("a" + string(r) + "b"); got == "a"+string(r)+"b" {
			t.Errorf("%U passes Safe", r)
		}
		if got := escapeControls("a" + string(r) + "b"); got == "a"+string(r)+"b" {
			t.Errorf("%U passes escapeControls", r)
		}
	}
	if Safe("é ñ 日本語 €") != "é ñ 日本語 €" {
		t.Error("ordinary text from a server is not changed")
	}
}

func TestATerminalThatCannotBeMadeReadyFallsBackToPlainLines(t *testing.T) {
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("show status\nshow whoami\n")), Out: &out,
		Raw: func() (func(), error) { return nil, errors.New("no tty") }}
	a, errA := e.ReadLine("osbc# ")
	b, errB := e.ReadLine("osbc# ")
	if a != "show status" || b != "show whoami" || errA != nil || errB != nil {
		t.Errorf("%q %v %q %v", a, errA, b, errB)
	}
	got := out.String()
	if strings.Count(got, "line editing is not available") != 1 || !strings.Contains(got, "no tty") {
		t.Errorf("said once, with the reason: %q", got)
	}
	if strings.Count(got, "osbc# ") != 2 {
		t.Errorf("the prompt is printed for plain lines: %q", got)
	}
}

// What a signal does to the process must not leave the terminal in the editor's mode.
func TestTheTerminalCanBePutBackFromASignalHandler(t *testing.T) {
	t.Cleanup(func() {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
	})
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	restores := 0
	var out lockedBuffer
	e := &Editor{calm: true, In: bufio.NewReader(r), Out: &out, Width: func() int { return 80 },
		Raw: func() (func(), error) { return func() { restores++ }, nil }}
	done := make(chan struct{})
	go func() {
		_, _ = e.ReadLine("> ")
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !activeTerminal() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !activeTerminal() {
		t.Fatal("the editor did not register its terminal")
	}
	RestoreTerminal()
	if restores != 1 || !strings.Contains(out.String(), esc+"[?2004l") {
		t.Errorf("restores %d, drawn %q", restores, out.String())
	}
	RestoreTerminal() // a second call, or the editor's own return, does nothing more
	_ = w.Close()
	<-done
	if restores != 1 {
		t.Errorf("the settings were put back %d times", restores)
	}
	if activeTerminal() {
		t.Error("the terminal is still registered after the line was read")
	}
	RestoreTerminal() // nothing registered: nothing happens
}

func TestTooManyCandidatesAreCappedWhenListed(t *testing.T) {
	var words []string
	for i := 0; i < 1000; i++ {
		words = append(words, strconv.Itoa(i)) // no common prefix: Tab lists them
	}
	_, drawn, _ := typeKeys(t, "\t\r", completeFrom(words...), nil)
	if n := strings.Count(drawn, "\r\n"); n > 250 {
		t.Errorf("%d lines of candidates were listed", n)
	}
	if !strings.Contains(drawn, "and 800 more") {
		t.Errorf("the cut is said: %q", drawn[max(0, len(drawn)-200):])
	}
}

// lockedBuffer is a buffer that two goroutines may write to (a signal handler restores the terminal while the editor draws).
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func iotestOneByte(s string) io.Reader { return iotest.OneByteReader(strings.NewReader(s)) }

func TestCommonPrefixNeverSplitsACharacter(t *testing.T) {
	if got := commonPrefix([]string{"é1", "é2"}); got != "é" {
		t.Errorf("%q", got)
	}
	if got := commonPrefix([]string{"ñandú", "ñandá"}); got != "ñand" {
		t.Errorf("%q", got)
	}
	if got := commonPrefix([]string{"aé", "aè"}); got != "a" {
		t.Errorf("é and è share a byte but not a character: %q", got)
	}
}

// What was typed ahead of a question (or pasted after a command) is not the answer to it.
func TestTypedAheadInputIsThrownAwayBeforeAConfirmationQuestion(t *testing.T) {
	var out bytes.Buffer
	flushed := 0
	s := &Shell{Out: &out, Err: &out, Interactive: true, Editor: &fakeEditor{}, FlushInput: func() { flushed++ },
		In: bufio.NewReader(strings.NewReader("yes\nyes\n"))}
	// the bytes are already in the reader's buffer, as they are when a burst arrived with the command
	if _, err := s.In.Peek(1); err != nil {
		t.Fatal(err)
	}
	if err := s.confirm("This drops the calls."); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("a yes typed ahead was taken as the answer: %v", err)
	}
	if flushed != 1 {
		t.Errorf("the terminal's input queue was flushed %d times", flushed)
	}
	// without an editor (a test, a script) the reader is the answer, as before
	s2 := &Shell{Out: &out, Err: &out, Interactive: true, In: bufio.NewReader(strings.NewReader("yes\n"))}
	if err := s2.confirm("Sure?"); err != nil {
		t.Errorf("%v", err)
	}
}

func TestAPasswordIsReadFromTheSharedReaderSoNothingTypedAheadIsLost(t *testing.T) {
	// "login admin" and the password arrive together: the editor takes the first line, the password prompt reads the second from the same reader
	in := bufio.NewReader(strings.NewReader("login admin\nS3cretPw\n"))
	h, _ := LoadHistory("", 10)
	var out bytes.Buffer
	e := &Editor{calm: true, In: in, Out: &out, Width: func() int { return 80 }, History: h}
	line, err := e.ReadLine("osbc# ")
	if line != "login admin" || err != nil {
		t.Fatalf("%q %v", line, err)
	}
	pw, err := ReadLine(in) // what the password prompt does with the same reader
	if pw != "S3cretPw" || err != nil {
		t.Errorf("%q %v", pw, err)
	}
	if strings.Contains(out.String(), "S3cretPw") || strings.Contains(strings.Join(h.Items(), "|"), "S3cretPw") {
		t.Error("the password was drawn or remembered")
	}
}

func TestOnlyTheFirstLineOfAMultiLinePasteIsKeptSoAPastedPasswordIsNotShown(t *testing.T) {
	line, drawn, err := chunkKeys(t, []string{pasteStart + "login admin\rS3cretPw\r" + pasteEnd, "\r"}, time.Second, nil, nil)
	if line != "login admin" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	if strings.Contains(drawn, "S3cretPw") {
		t.Errorf("the second line of the paste was drawn: %q", drawn)
	}
	if strings.Count(drawn, "\a") != 1 {
		t.Errorf("what was dropped is signalled once: %q", drawn)
	}
	// a paste of one line (with or without its line break) rings no bell
	_, drawn, _ = chunkKeys(t, []string{pasteStart + "show status\n" + pasteEnd, "\r"}, time.Second, nil, nil)
	if strings.Contains(drawn, "\a") {
		t.Errorf("nothing was dropped: %q", drawn)
	}
}

func TestAPasteThatNeverEndsCanBeLeftWithCtrlC(t *testing.T) {
	// the user's own Ctrl-C, long after the text: the line is dropped, and what the user types two seconds later is read
	line, _, err := chunkKeys(t, []string{"x" + pasteStart + "abc", "\x03", "show status", "\r"}, 2*time.Second, nil, nil)
	if line != "show status" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	// a start mark inside a paste is an escape inside a paste: proof that it is hostile
	if line, drawn, _ := typeKeys(t, pasteStart+"a"+pasteStart+"b"+pasteEnd+"\r", nil, nil); line != "" || !strings.Contains(drawn, "dropped") {
		t.Errorf("%q %q", line, drawn)
	}
}

func TestWhatFollowsAPasteInTheSameBurstCannotRunAnything(t *testing.T) {
	// a paste whose text holds the end mark, followed by what the attacker wants run: the line breaks of the rest of the burst do not end the line
	in := bufio.NewReader(strings.NewReader(pasteStart + "harmless " + pasteEnd + "\rrollback\r" + pasteEnd))
	e := &Editor{calm: true, In: in, Out: io.Discard, Width: func() int { return 80 }}
	line, err := e.ReadLine("> ")
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line was run: %q %v", line, err)
	}
	// typed after the paste (not in the same burst) Enter works as usual
	if line, _, _ := chunkKeys(t, []string{pasteStart + "show status" + pasteEnd, "\r"}, time.Second, nil, nil); line != "show status" {
		t.Errorf("%q", line)
	}
}

func TestAnSS3SequenceThatBreaksOffLetsTheNextKeyThrough(t *testing.T) {
	if line, _, _ := typeKeys(t, "show "+esc+"O\rstatus\r", nil, nil); line != "show " {
		t.Errorf("Enter after a broken SS3 sequence ends the line: %q", line)
	}
}

func TestTheOverflowOfALineIsForgottenWhenTheLineIsCleared(t *testing.T) {
	line, _, err := withSteps(t, []string{strings.Repeat("a", maxLine+10) + "\x03show status", "\r"}, []time.Duration{2 * time.Second, time.Second}, nil, nil)
	if line != "show status" || err != nil {
		t.Errorf("a new line after the cleared one is not refused: %q %v", line, err)
	}
}

func TestTheTerminalIsPutBackBeforeAnythingIsWrittenToIt(t *testing.T) {
	var out lockedBuffer
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("x\r")), Out: &out, Width: func() int { return 80 },
		Raw: func() (func(), error) { return func() { _, _ = out.Write([]byte("<RESTORED>")) }, nil }}
	if _, err := e.ReadLine("> "); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Index(got, "<RESTORED>") > strings.Index(got, pasteOff) || !strings.Contains(got, pasteOff) {
		t.Errorf("a stopped terminal (Ctrl-S) would hold the restore behind a write: %q", got)
	}
}

func TestAfterTheTerminalWasPutBackForAnExitTheEditorDoesNotTakeItAgain(t *testing.T) {
	t.Cleanup(func() {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
	})
	RestoreTerminal()
	raws := 0
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("show status\r")), Out: io.Discard, Width: func() int { return 80 },
		Raw: func() (func(), error) { raws++; return func() {}, nil }}
	if line, err := e.ReadLine("> "); line != "" || !errors.Is(err, io.EOF) || raws != 0 {
		t.Errorf("%q %v, raw mode entered %d times", line, err, raws)
	}
}

// A Ctrl-C byte inside a paste is pasted data, not the user's key: it does not leave the paste (and the rest of the paste is not typed).
func TestACtrlCInsideAPasteIsDataAndCannotReleaseTheRest(t *testing.T) {
	line, _, err := pasteKeys(t, pasteStart+"harmless\x03rm everything\r"+pasteEnd, nil, nil)
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a paste ran something: %q %v", line, err)
	}
	// the user's own Ctrl-C, a pause after the text, leaves a paste that never ends
	if line, _, err := chunkKeys(t, []string{pasteStart + "abc", "\x03", "show status", "\r"}, 2*time.Second, nil, nil); line != "show status" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

// What reaches the program in several reads, each a few milliseconds after the one before, is still one paste.
func TestAPasteInSeveralReadsCannotCloseItselfAndRunTheRest(t *testing.T) {
	chunks := []string{pasteStart + "x" + pasteEnd + " evil cmd\r", "\x03rollback\r", "more" + pasteEnd + "\r\x7f\x7f\r", "\r"}
	for _, step := range []time.Duration{0, time.Millisecond, 10 * time.Millisecond, 50 * time.Millisecond} {
		line, _, err := chunkKeys(t, chunks, step, nil, nil)
		if line != "" || !errors.Is(err, io.EOF) {
			t.Errorf("step %v: a line was run: %q %v", step, line, err)
		}
	}
	// a person's Enter, after a pause, ends the line
	if line, _, err := chunkKeys(t, []string{pasteStart + "show status" + pasteEnd, "\r"}, 300*time.Millisecond, nil, nil); line != "show status" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	// so does a person's Enter that comes while the paste's own bytes are still arriving? No: it is not told from them
	if line, _, _ := chunkKeys(t, []string{pasteStart + "show status" + pasteEnd, "\r"}, 20*time.Millisecond, nil, nil); line != "" {
		t.Errorf("an Enter 20 ms after the paste is part of it: %q", line)
	}
}

// Without bracketed paste a burst is told by the time between the bytes, not by what happens to be in the buffer.
func TestKeysSentCloseTogetherAreNotKeysEvenWhenTheReadsSplitThem(t *testing.T) {
	complete := completeFrom("status")
	for _, step := range []time.Duration{0, 5 * time.Millisecond, 50 * time.Millisecond} {
		// Ctrl-A at the start of a read, Tab alone in a read: neither does anything a person did not ask for; the person's Enter comes a second later
		line, _, _ := withSteps(t, []string{"ab", "\x01", "c", "\t", "d", "\r"}, []time.Duration{0, step, step, step, step, time.Second}, complete, nil)
		if line != "abcd" {
			t.Errorf("step %v: %q", step, line)
		}
	}
	// a person's keys, a moment apart, work
	if line, _, _ := chunkKeys(t, []string{"b", "\x01", "a", "\r"}, 300*time.Millisecond, nil, nil); line != "ab" {
		t.Errorf("%q", line)
	}
}

func TestAnOverflowedLineCannotBeRunInPartThroughTheHistory(t *testing.T) {
	h, _ := LoadHistory("", 10)
	_ = h.Add("show whoami")
	line, _, err := withSteps(t, []string{strings.Repeat("a", maxLine+10), up, down, "\r"}, []time.Duration{0, time.Second, time.Second, time.Second}, nil, h)
	if line != "" || !errors.Is(err, ErrLineTooLong) {
		t.Errorf("a line that did not fit was run in part: %d bytes, %v", len(line), err)
	}
	// but a line recalled from the history is a fresh line
	if line, _, err := withSteps(t, []string{strings.Repeat("a", maxLine+10), up, "\r"}, []time.Duration{0, time.Second, time.Second}, nil, h); line != "show whoami" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

func TestCompletionCannotPushALinePastTheLimit(t *testing.T) {
	long := func(string) (int, []string) { return maxLine - 2, []string{strings.Repeat("b", 50)} }
	line, drawn, err := typeKeys(t, strings.Repeat("a", maxLine-2)+"\t\r", long, nil)
	if err != nil || len(line) != maxLine-2 || strings.Contains(line, "b") {
		t.Errorf("%d bytes, %v", len(line), err)
	}
	if !strings.Contains(drawn, "\a") {
		t.Error("the refusal is signalled")
	}
}

// Taking the terminal and being told to exit cannot cross: either the terminal is taken and then put back, or it is not taken.
func TestTakingTheTerminalAndExitingCannotCross(t *testing.T) {
	for i := 0; i < 300; i++ {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
		raws, restores := 0, 0
		var mu sync.Mutex
		done := make(chan struct{})
		go func() {
			_, _ = takeTerminal(func() (func(), error) {
				mu.Lock()
				raws++
				mu.Unlock()
				return func() { mu.Lock(); restores++; mu.Unlock() }, nil
			}, nil)
			close(done)
		}()
		RestoreTerminal()
		<-done
		mu.Lock()
		r, b := raws, restores
		mu.Unlock()
		if r != b {
			t.Fatalf("round %d: the terminal was taken %d times and put back %d times: the process would exit with it raw", i, r, b)
		}
		RestoreTerminal()
	}
	termMu.Lock()
	terminating = false
	termMu.Unlock()
}

func TestArrowKeysCloseBehindAPasteAreReadAndNotActedOn(t *testing.T) {
	h, _ := LoadHistory("", 10)
	_ = h.Add("show whoami")
	line, _, err := chunkKeys(t, []string{pasteStart + "ab" + pasteEnd + up + left + "X", "\r"}, 2*time.Second, nil, h)
	if line != "" || err != nil {
		t.Errorf("an arrow close behind a paste: the line was dropped, and nothing ran: %q %v", line, err)
	}
	// after a pause the arrows are the user's
	h2, _ := LoadHistory("", 10)
	_ = h2.Add("show whoami")
	line, _, err = chunkKeys(t, []string{pasteStart + "ab" + pasteEnd, up, "\r"}, 2*time.Second, nil, h2)
	if line != "show whoami" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

// The guard follows the last byte read, whatever read it (an escape sequence is read byte by byte inside the parser).
func TestAForgedEndMarkWithALongEscapeSequenceStillCannotRunAnything(t *testing.T) {
	for _, step := range []time.Duration{0, 10 * time.Millisecond, 50 * time.Millisecond} {
		for name, chunks := range map[string][]string{
			"osc":  {pasteStart + "x" + pasteEnd + esc + "]0;", "aaaa", "bbbb\x07\rrollback\r"},
			"csi":  {pasteStart + "x" + pasteEnd + esc + "[1", "1", "1A\rrollback\r"},
			"dcs":  {pasteStart + "x" + pasteEnd + esc + "Pxx", "yy" + esc, "\\\rrollback\r"},
			"text": {pasteStart + "x" + pasteEnd + "aaa", "bbb", "\rrollback\r"},
		} {
			line, _, err := chunkKeys(t, chunks, step, nil, nil)
			if line != "" || !errors.Is(err, io.EOF) {
				t.Errorf("%s at %v: a line was run: %q %v", name, step, line, err)
			}
		}
	}
}

// Timing cannot tell a slow paste from a person; a control code in a paste, or any byte close behind its end mark, proves the paste hostile, and
// the input is then dropped until it has been quiet for a second, whatever the gaps inside it.
func TestASlowHostilePasteIsDrainedWhateverTheGaps(t *testing.T) {
	for _, gap := range []time.Duration{150 * time.Millisecond, 400 * time.Millisecond, 900 * time.Millisecond} {
		for name, chunks := range map[string][]string{
			"a control after a pause": {pasteStart + "harmless", "\x03rollback\r" + pasteEnd},
			"a kill key":              {pasteStart + "harmless", "\x15rollback\r" + pasteEnd},
			"a forged end mark":       {pasteStart + "x" + pasteEnd + strings.Repeat(up, 50), "\x15rollback\r"},
			"padding, a pause, a key": {pasteStart + "x" + pasteEnd + strings.Repeat("a", 100), "\x7f\x7frollback", "\r"},
		} {
			line, drawn, err := chunkKeys(t, chunks, gap, nil, nil)
			if line != "" || !errors.Is(err, io.EOF) {
				t.Errorf("%s, gap %v: a line was run: %q %v", name, gap, line, err)
			}
			if !strings.Contains(drawn, "dropped") && !strings.Contains(drawn, "^C") {
				t.Errorf("%s: the user is told: %q", name, drawn)
			}
		}
	}
	// the drain ends after two quiet seconds: the user can type again
	if line, _, err := chunkKeys(t, []string{pasteStart + "x\x01", "show status", "\r"}, 2*time.Second, nil, nil); line != "show status" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	// and it reaches into the next line, which is where a paste's remaining lines would land
	var out bytes.Buffer
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{calm: true, In: bufio.NewReader(&steppedReader{r: &chunkReader{chunks: []string{pasteStart + "a\x01b" + pasteEnd + "\r", "rollback\r", "show status\r"}}, clk: clk, step: 20 * time.Millisecond}),
		Out: &out, Width: func() int { return 80 }, now: clk.now}
	a, errA := e.ReadLine("> ")
	b, errB := e.ReadLine("> ")
	if a != "" || !errors.Is(errA, io.EOF) && errA != nil || b != "" {
		t.Errorf("%q %v %q %v", a, errA, b, errB)
	}
}

func TestTheInputQueueIsFlushedWhenAPasteIsFoundHostile(t *testing.T) {
	flushed := 0
	var out bytes.Buffer
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{calm: true, In: bufio.NewReader(&steppedReader{r: &chunkReader{chunks: []string{pasteStart + "a\x01b" + pasteEnd + "\rmore\r"}}, clk: clk, step: 0}), Out: &out,
		Width: func() int { return 80 }, now: clk.now, Flush: func() { flushed++ }}
	_, _ = e.ReadLine("> ")
	if flushed != 1 {
		t.Errorf("flushed %d times", flushed)
	}
}

func TestBracketedPasteIsSwitchedOnUnderTheLockSoAnExitCannotLeaveItOn(t *testing.T) {
	for i := 0; i < 200; i++ {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
		r, w := io.Pipe()
		var out lockedBuffer
		e := &Editor{calm: true, In: bufio.NewReader(r), Out: &out, Width: func() int { return 80 }, Raw: func() (func(), error) { return func() {}, nil }}
		done := make(chan struct{})
		go func() {
			_, _ = e.ReadLine("> ")
			close(done)
		}()
		RestoreTerminal() // what a signal handler does, at any moment
		_ = w.Close()
		<-done
		got := out.String()
		if on := strings.LastIndex(got, pasteOn); on >= 0 && strings.LastIndex(got, pasteOff) < on {
			t.Fatalf("round %d: bracketed paste was switched on after it was switched off: %q", i, got)
		}
	}
	termMu.Lock()
	terminating = false
	termMu.Unlock()
}

func TestTheTerminalIsPutBackBeforeTheHandlerIsToldItIsDone(t *testing.T) {
	for i := 0; i < 300; i++ {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
		raws, restores := 0, 0
		var mu sync.Mutex
		e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("")), Out: io.Discard, Width: func() int { return 80 },
			Raw: func() (func(), error) {
				mu.Lock()
				raws++
				mu.Unlock()
				return func() { mu.Lock(); restores++; mu.Unlock() }, nil
			}}
		done := make(chan struct{})
		go func() {
			_, _ = e.ReadLine("> ")
			close(done)
		}()
		RestoreTerminal()
		mu.Lock()
		r, b := raws, restores
		mu.Unlock()
		if r != b {
			t.Fatalf("round %d: RestoreTerminal returned with the terminal taken %d times and put back %d times: the exit would leave it raw", i, r, b)
		}
		<-done
	}
	termMu.Lock()
	terminating = false
	termMu.Unlock()
}

func TestAKeyIgnoredInABurstRingsTheBellSoThePersonPressesItAgain(t *testing.T) {
	_, drawn, _ := chunkKeys(t, []string{"a", "\t"}, 50*time.Millisecond, completeFrom("status"), nil)
	if !strings.Contains(drawn, "\a") {
		t.Errorf("an ignored key is signalled: %q", drawn)
	}
}

// A sequence that breaks off gives its byte back, and the time it came: the key is a person's key, not part of a burst.
func TestAKeyAfterABrokenSequenceKeepsItsOwnTiming(t *testing.T) {
	complete := completeFrom("status")
	line, _, _ := typeKeys(t, "st"+esc+"[1\t\r", complete, nil)
	if line != "status " {
		t.Errorf("Tab after a broken sequence, typed a second later, completes: %q", line)
	}
}

// An exit that is restoring the terminal waits for the restore that is under way to finish: when RestoreTerminal returns the terminal is back.
func TestRestoreTerminalWaitsForTheRestoreThatIsUnderWay(t *testing.T) {
	t.Cleanup(func() {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
	})
	started, proceed := make(chan struct{}), make(chan struct{})
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("")), Out: io.Discard, Width: func() int { return 80 },
		Raw: func() (func(), error) { return func() { close(started); <-proceed }, nil }}
	read := make(chan struct{})
	go func() {
		_, _ = e.ReadLine("> ")
		close(read)
	}()
	<-started // the editor's own restore is running
	returned := make(chan struct{})
	go func() {
		RestoreTerminal()
		close(returned)
	}()
	select {
	case <-returned:
		t.Fatal("RestoreTerminal returned while the editor's restore was still running: the exit would go before the terminal is back")
	case <-time.After(150 * time.Millisecond):
	}
	close(proceed)
	<-returned
	<-read
}

// signalWriter tells when pasteOn is being written and holds the write until it is let go.
type signalWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	seen    chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *signalWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), pasteOn) {
		w.once.Do(func() { close(w.seen) })
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *signalWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// Bracketed paste is switched on while the terminal is being taken, under the lock an exit needs: an exit cannot switch it off and then have it
// switched on again behind it.
func TestAnExitCannotSwitchBracketedPasteOffBeforeItIsOn(t *testing.T) {
	t.Cleanup(func() {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
	})
	w := &signalWriter{seen: make(chan struct{}), release: make(chan struct{})}
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("")), Out: w, Width: func() int { return 80 },
		Raw: func() (func(), error) { return func() {}, nil }}
	read := make(chan struct{})
	go func() {
		_, _ = e.ReadLine("> ")
		close(read)
	}()
	<-w.seen // the editor is switching bracketed paste on, holding the terminal
	returned := make(chan struct{})
	go func() {
		RestoreTerminal()
		close(returned)
	}()
	select {
	case <-returned:
		t.Fatal("an exit went through while the terminal was being taken")
	case <-time.After(150 * time.Millisecond):
	}
	close(w.release)
	<-returned
	<-read
	got := w.String()
	if on, off := strings.LastIndex(got, pasteOn), strings.LastIndex(got, pasteOff); on < 0 || off < on {
		t.Errorf("bracketed paste is left on: %q", got)
	}
}

// The bytes of the end mark are read like every other byte: the time behind them is measured from the last of them.
func TestAnEndMarkSplitAcrossReadsStillGuardsWhatFollowsIt(t *testing.T) {
	for _, step := range []time.Duration{0, 20 * time.Millisecond, 150 * time.Millisecond, 400 * time.Millisecond} {
		line, drawn, err := chunkKeys(t, []string{pasteStart + "x" + esc, "[201~rollback 3\r"}, step, nil, nil)
		if line != "" || !errors.Is(err, io.EOF) {
			t.Errorf("step %v: a line was run: %q %v", step, line, err)
		}
		if !strings.Contains(drawn, "dropped") {
			t.Errorf("step %v: what comes right behind the end mark is proof of a hostile paste, however the mark was cut: %q", step, drawn)
		}
	}
}

// A stall inside a paste that was proven hostile ends the drain, but the rest of the paste still cannot run anything: a burst's Enter is not
// honoured on a line that is not trusted yet, and a stray end mark proves hostility again.
func TestADrainEndingInAStallLeavesTheRestOfThePasteUnableToRunAnything(t *testing.T) {
	line, _, err := chunkKeys(t, []string{pasteStart + "a\x03", "rollback 3\r" + pasteEnd}, time.Second+time.Millisecond, nil, nil)
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line was run: %q %v", line, err)
	}
	// the person's own Enter, a pause later, runs the line
	line, _, err = chunkKeys(t, []string{pasteStart + "a\x03", "show status", "\r"}, 2*time.Second, nil, nil)
	if line != "show status" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	// and the editor trusts the input again: the next line is an ordinary one
	e, _ := newEditorFor([]string{pasteStart + "a\x03", "show status", "\r", "show whoami\r"}, 2*time.Second)
	a, _ := e.ReadLine("> ")
	b, errB := e.ReadLine("> ")
	if a != "show status" || b != "show whoami" || errB != nil {
		t.Errorf("%q %q %v", a, b, errB)
	}
	// an end mark where no paste is open is proof of a hostile text too: no terminal sends one
	line, drawn, err := chunkKeys(t, []string{"show" + pasteEnd, "\r"}, 2*time.Second, nil, nil)
	if line != "" || err != nil || !strings.Contains(drawn, "dropped") {
		t.Errorf("a stray end mark: %q %v %q", line, err, drawn)
	}
}

func newEditorFor(chunks []string, step time.Duration) (*Editor, *bytes.Buffer) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	var out bytes.Buffer
	return &Editor{calm: true, In: bufio.NewReader(&steppedReader{r: &chunkReader{chunks: chunks}, clk: clk, step: step}), Out: &out, Width: func() int { return 80 }, now: clk.now}, &out
}

// Typed-ahead keys that arrive as one burst after a slow first key: the keys that were ignored mean the line is not what the person typed, so the
// Enter of the same burst does not run it.
func TestAnEnterInABurstDoesNotRunALineWhoseKeysWereIgnored(t *testing.T) {
	for name, keys := range map[string]string{
		"ctrl-u": "ollback 3\x15show status\r",
		"ctrl-w": "ser delete bob\x17alice\r",
		"ctrl-a": "ollback\x01x\r",
		"tab":    "ollback\t\r",
	} {
		line, drawn, err := chunkKeys(t, []string{"r", keys}, time.Second, completeFrom("status"), nil)
		if line != "" || !errors.Is(err, io.EOF) {
			t.Errorf("%s: a different command ran: %q %v", name, line, err)
		}
		if !strings.Contains(drawn, "\a") {
			t.Errorf("%s: the refusal is signalled", name)
		}
	}
	// the person presses Enter again, a pause later, and sees what runs
	line, _, err := chunkKeys(t, []string{"r", "ollback\x01x", "\r"}, time.Second, nil, nil)
	if err != nil || line != "xrollback" && line != "rollbackx" {
		t.Errorf("%q %v", line, err)
	}
}

// A forged end mark and a stall: what the attacker puts after it is not run by a burst's Enter.
func TestAFinishedPasteLeavesTheLineUntrustedForABurstEnter(t *testing.T) {
	line, _, err := chunkKeys(t, []string{pasteStart + "x" + pasteEnd, "rollback 3\r"}, 150*time.Millisecond, nil, nil)
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line was run: %q %v", line, err)
	}
	// the person's own Enter, a pause after the last byte, runs it
	line, _, err = chunkKeys(t, []string{pasteStart + "x" + pasteEnd, "rollback 3", "\r"}, 150*time.Millisecond, nil, nil)
	if line != "xrollback 3" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

func TestALineScrolledSidewaysShowsThatTextIsOffScreen(t *testing.T) {
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(iotestOneByte(strings.Repeat("a", 30) + "rollback 3" + strings.Repeat(" ", 60) + "show status" + home)), Out: &out, Width: func() int { return 40 }}
	e.In = bufio.NewReader(iotestOneByte(strings.Repeat("a", 30) + "rollback 3" + strings.Repeat(" ", 60) + "show status"))
	_, _ = e.ReadLine("osbc# ")
	got := out.String()
	if !strings.Contains(got, "osbc# <") {
		t.Errorf("text hidden on the left is shown by a mark: %q", got[max(0, len(got)-120):])
	}
	// at the start of a long line the end is marked
	out.Reset()
	e = &Editor{calm: true, In: bufio.NewReader(iotestOneByte(strings.Repeat("b", 100) + strings.Repeat(left, 100) + "\r")), Out: &out, Width: func() int { return 40 }}
	_, _ = e.ReadLine("osbc# ")
	parts := strings.Split(out.String(), "\r")
	last := ""
	for _, p := range parts {
		if strings.Contains(p, "osbc# b") {
			last = p
		}
	}
	if !strings.Contains(last+out.String(), "b>") {
		t.Errorf("text hidden on the right is shown by a mark: %q", out.String()[:200])
	}
	// no mark when everything fits
	out.Reset()
	e = &Editor{calm: true, In: bufio.NewReader(iotestOneByte("show status\r")), Out: &out, Width: func() int { return 80 }}
	_, _ = e.ReadLine("osbc# ")
	if strings.Contains(out.String(), "<") || strings.Contains(out.String(), ">") {
		t.Errorf("%q", out.String())
	}
}

func TestLettersOfRightToLeftScriptsAreNotTypable(t *testing.T) {
	for name, r := range map[string]string{"hebrew": "א", "arabic": "ا", "syriac": "ܐ", "thaana": "ހ", "nko": "ߊ", "adlam": "\U0001E900"} {
		if line, _, _ := typeKeys(t, "a"+r+"b\r", nil, nil); line != "ab" {
			t.Errorf("%s: %q", name, line)
		}
	}
	if line, _, _ := typeKeys(t, "show é ñ ü ß Ж α\r", nil, nil); line != "show é ñ ü ß Ж α" {
		t.Errorf("left-to-right letters are kept: %q", line)
	}
}

func TestFocusReportsAreSwitchedOffWhileEditing(t *testing.T) {
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("x\r")), Out: &out, Width: func() int { return 80 }, Raw: func() (func(), error) { return func() {}, nil }}
	_, _ = e.ReadLine("> ")
	if !strings.Contains(out.String(), esc+"[?1004l") {
		t.Errorf("focus reporting is switched off, so that a report left on by another program cannot reach the editor: %q", out.String())
	}
}

// stepsReader gives the chunks in a read each, moving the clock by the step of that read.
type stepsReader struct {
	chunks  []string
	steps   []time.Duration
	clk     *fakeClock
	started bool
}

func (r *stepsReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	if !r.started { // the pause of a chunk comes before its first read; the rest of a big chunk follows at once
		r.clk.t = r.clk.t.Add(r.steps[0])
		r.started = true
	}
	n := copy(p, r.chunks[0])
	if n < len(r.chunks[0]) {
		r.chunks[0] = r.chunks[0][n:]
		return n, nil
	}
	r.chunks, r.steps, r.started = r.chunks[1:], r.steps[1:], false
	return n, nil
}

// withSteps feeds chunks with their own pause before each.
func withSteps(t *testing.T, chunks []string, steps []time.Duration, complete func(string) (int, []string), h *History) (string, string, error) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	return feedAt(&stepsReader{chunks: append([]string(nil), chunks...), steps: append([]time.Duration(nil), steps...), clk: clk}, clk, complete, h)
}

func TestALineThatHeldAHostilePasteIsNotRunByABurstEnter(t *testing.T) {
	line, _, err := chunkKeys(t, []string{"show" + pasteEnd, "ab\r"}, 2*time.Second, nil, nil)
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line was run: %q %v", line, err)
	}
}

// A person's Enter right behind a paste (paste-and-Enter macros, a fast Cmd-V and Enter) is not an attack: it is not honoured, and nothing is
// dropped or called hostile.
func TestAnEnterRightBehindAPasteIsRefusedNotCalledAnAttack(t *testing.T) {
	line, drawn, err := withSteps(t, []string{pasteStart + "ab" + pasteEnd, "\r", "\r"}, []time.Duration{0, 10 * time.Millisecond, time.Second}, nil, nil)
	if line != "ab" || err != nil {
		t.Errorf("the second Enter, a pause later, runs the line: %q %v", line, err)
	}
	if strings.Contains(drawn, "dropped") || !strings.Contains(drawn, "\a") {
		t.Errorf("no notice of an attack, a bell instead: %q", drawn)
	}
	// anything else right behind the end mark is still proof
	_, drawn, _ = withSteps(t, []string{pasteStart + "ab" + pasteEnd, "x"}, []time.Duration{0, 10 * time.Millisecond}, nil, nil)
	if !strings.Contains(drawn, "right behind a paste") {
		t.Errorf("the notice says what happened: %q", drawn)
	}
}

// A byte that was already buffered with the one before it is a burst, whatever the clock says: a delay between reading the two is the program's.
func TestBytesAlreadyBufferedTogetherAreABurstWhateverTheClockSays(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	tick := func() time.Time { clk.t = clk.t.Add(time.Second); return clk.t } // every byte seems a second after the one before
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader(pasteStart + "x" + pasteEnd + "rollback 3\r")), Out: &out, Width: func() int { return 80 }, now: tick}
	line, err := e.ReadLine("> ")
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line was run: %q %v", line, err)
	}
	e = &Editor{calm: true, In: bufio.NewReader(strings.NewReader("ab\x01c\r")), Out: &out, Width: func() int { return 80 }, now: tick}
	if line, err := e.ReadLine("> "); line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a burst's Ctrl-A is ignored and its Enter does not run the line: %q %v", line, err)
	}
}

func TestOnlyTheCharactersACommandIsWrittenInAreTypable(t *testing.T) {
	for name, r := range map[string]rune{
		// two columns
		"watch": 0x231a, "alarm clock": 0x23f0, "umbrella": 0x2614, "high voltage": 0x26a1, "check mark button": 0x2705, "star": 0x2b50,
		"left angle bracket": 0x2329, "mahjong": 0x1f004, "squared ab": 0x1f18e, "squared cjk": 0x1f202, "hangul jamo extended": 0xa960,
		"tangut": 0x17000, "kana supplement": 0x1b000, "small kana": 0x1b132,
		// zero columns
		"hangul medial": 0x1161, "hangul final": 0x11a8, "hangul extended b": 0xd7b0,
		// right to left
		"hebrew": 0x5d0, "arabic": 0x627, "phoenician": 0x10900, "kharoshthi": 0x10a00, "avestan": 0x10b00, "old turkic": 0x10c00, "cypriot": 0x10800,
		"sogdian": 0x10f30, "siyaq number": 0x1ec71, "arabic presentation": 0xfb50, "syriac": 0x710, "thaana": 0x780, "nko": 0x7ca,
		// not assigned, or not a character
		"unassigned": 0x378, "noncharacter": 0xfdd0, "last code point": 0x10ffff, "unassigned tag": 0xe0080, "private use": 0xe000, "surrogate": 0xd800,
		// invisible, combining, wide letters, other spaces
		"zero width space": 0x200b, "combining acute": 0x301, "fullwidth a": 0xff21, "ideographic space": 0x3000, "no-break space": 0xa0, "emoji": 0x1f600,
		"cjk": 0x65e5, "hangul syllable": 0xd55c, "soft hyphen": 0xad,
	} {
		if typable(r) {
			t.Errorf("%s (%U) is typable", name, r)
		}
	}
	for _, r := range "abcXYZ019 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~éñüßøåçÅÆœŁńžÞþðĳ€£¥©®°±×÷–—‘’“”…•†‡‰‹›αβγΩжЖюяІїєҐ→←↑↓≤≥≠≈∞∑√" {
		if !typable(r) {
			t.Errorf("%q is not typable", r)
		}
	}
}

func TestTheDrainDropsWhatIsBufferedTogetherWhateverTheClockSays(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	tick := func() time.Time { clk.t = clk.t.Add(1100 * time.Millisecond); return clk.t } // every byte seems longer than the drain's quiet time after the one before
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader(pasteStart + "a\x01rollback 3")), Out: &out, Width: func() int { return 80 }, now: tick}
	_, _ = e.ReadLine("> ")
	if strings.Contains(out.String(), "rollback") {
		t.Errorf("what was buffered with a hostile byte was typed into the line: %q", out.String())
	}
}

// The escape keys are keys too: in a burst they make the line untrusted, so the Enter of the same burst does not run what they recalled or edited.
func TestEscapeKeysInABurstMakeTheLineUntrusted(t *testing.T) {
	h, _ := LoadHistory("", 10)
	_ = h.Add("rollback 3")
	for name, keys := range map[string]string{
		"up":          up + "\r",
		"up and end":  up + end + "\r",
		"home, del":   "x" + home + del + "rollback 3\r",
		"ss3 up":      esc + "OA\r",
		"down":        down + "\r",
		"left, right": "abc" + left + right + "\r",
	} {
		hh, _ := LoadHistory("", 10)
		_ = hh.Add("rollback 3")
		line, _, err := pasteKeys(t, keys, nil, hh)
		if line != "" || !errors.Is(err, io.EOF) {
			t.Errorf("%s: a line was run: %q %v", name, line, err)
		}
	}
	// typed a moment apart, the same keys work and the Enter runs what they made
	line, _, err := typeKeys(t, up+"\r", nil, h)
	if line != "rollback 3" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	// a held arrow, then Enter after a pause, works
	hh, _ := LoadHistory("", 10)
	_ = hh.Add("one")
	_ = hh.Add("two")
	line, _, err = chunkKeys(t, []string{up, up, up, "\r"}, 30*time.Millisecond, nil, hh)
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("an Enter 30 ms behind the arrows is part of the burst: %q %v", line, err)
	}
	line, _, err = withSteps(t, []string{up, up, "\r"}, []time.Duration{0, 30 * time.Millisecond, time.Second}, nil, hh)
	if line != "one" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

// clockWriter makes every write take d on the fake clock: a slow terminal, or a program that is busy.
type clockWriter struct {
	clk *fakeClock
	d   time.Duration
	buf bytes.Buffer
}

func (w *clockWriter) Write(p []byte) (int, error) {
	w.clk.t = w.clk.t.Add(w.d)
	return w.buf.Write(p)
}

// The gap is the time the editor waited for the byte, not the time since the byte before: a redraw that takes long makes a byte that was already
// waiting in the terminal look no later.
func TestASlowRedrawDoesNotMakeABytesWaitingInTheTerminalLookLikeAPerson(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	w := &clockWriter{clk: clk, d: 200 * time.Millisecond}
	e := &Editor{calm: true, In: bufio.NewReader(&steppedReader{r: &chunkReader{chunks: []string{pasteStart + "rollback 3" + pasteEnd, "\r"}}, clk: clk, step: 0}),
		Out: w, Width: func() int { return 80 }, now: clk.now}
	line, err := e.ReadLine("> ")
	if line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line was run: %q %v", line, err)
	}
}

// The terminal is not changed before bracketed paste is on and focus reports are off: a setup write that blocks leaves it as it was.
func TestASetupWriteThatBlocksLeavesTheTerminalAsItWas(t *testing.T) {
	t.Cleanup(func() {
		termMu.Lock()
		terminating = false
		termMu.Unlock()
	})
	w := &signalWriter{seen: make(chan struct{}), release: make(chan struct{})}
	var mu sync.Mutex
	raws := 0
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("")), Out: w, Width: func() int { return 80 },
		Raw: func() (func(), error) { mu.Lock(); raws++; mu.Unlock(); return func() {}, nil }}
	read := make(chan struct{})
	go func() {
		_, _ = e.ReadLine("> ")
		close(read)
	}()
	<-w.seen
	mu.Lock()
	n := raws
	mu.Unlock()
	if n != 0 {
		t.Errorf("the terminal was changed while the first write was still blocked: an exit then leaves it raw")
	}
	close(w.release)
	<-read
}

// The key that starts a burst comes after the idle, so it is never "fast"; what is fast is what follows it. A control or escape key followed at
// once by anything makes the line untrusted.
func TestABurstThatStartsWithAnEditingKeyDoesNotRunWhatItRecalled(t *testing.T) {
	for name, keys := range map[string]string{
		"up, enter":       up + "\r",
		"ss3 up, enter":   esc + "OA\r",
		"ctrl-p, enter":   "\x10\r",
		"ctrl-u, text":    "\x15rollback 3\r",
		"ctrl-a, text":    "\x01rollback 3\r",
		"end, text":       end + "rollback 3\r",
		"tab, enter":      "\t\r",
		"ctrl-w, enter":   "\x17\r",
		"home, del, text": home + del + "rollback 3\r",
	} {
		h, _ := LoadHistory("", 10)
		_ = h.Add("rollback 3")
		line, _, err := withSteps(t, []string{keys}, []time.Duration{2 * time.Second}, completeFrom("status"), h)
		if line != "" || !errors.Is(err, io.EOF) {
			t.Errorf("%s: a line was run: %q %v", name, line, err)
		}
	}
	// typed a moment apart, a person's keys work
	h, _ := LoadHistory("", 10)
	_ = h.Add("rollback 3")
	if line, _, err := typeKeys(t, up+"\r", nil, h); line != "rollback 3" || err != nil {
		t.Errorf("%q %v", line, err)
	}
	// Backspace and the like do not count: a fast typist who corrects a letter and presses Enter is not held up
	if line, _, err := withSteps(t, []string{"ab", "\x7f", "c", "\r"}, []time.Duration{time.Second, time.Second, 150 * time.Millisecond, 150 * time.Millisecond}, nil, nil); line != "ac" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

// What is left in the buffer when a line starts came in the same read as the line before it: it is a burst, and its Enter does not run it.
func TestTheLinesOfAPasteThatFollowTheFirstAreNotRunByTheirOwnEnter(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{calm: true, In: bufio.NewReader(&stepsReader{chunks: []string{"a\rrollback 3\r"}, steps: []time.Duration{2 * time.Second}, clk: clk}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	a, errA := e.ReadLine("> ")
	b, errB := e.ReadLine("> ")
	if a != "a" || errA != nil {
		t.Errorf("%q %v", a, errA)
	}
	if b != "" || !errors.Is(errB, io.EOF) {
		t.Errorf("the second line of the paste was run: %q %v", b, errB)
	}
	// typed ahead the same way, a person's Enter after a pause runs it
	e = &Editor{calm: true, In: bufio.NewReader(&stepsReader{chunks: []string{"a\rrollback 3", "\r"}, steps: []time.Duration{2 * time.Second, time.Second}, clk: clk}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	_, _ = e.ReadLine("> ")
	if b, err := e.ReadLine("> "); b != "rollback 3" || err != nil {
		t.Errorf("%q %v", b, err)
	}
}

// Ctrl-H is Backspace: a fast typist who corrects a letter is not held up, and the Enter after it runs.
func TestACorrectionWithCtrlHDoesNotMakeTheLineUntrusted(t *testing.T) {
	line, _, err := withSteps(t, []string{"ab", "\x08", "c", "\r"}, []time.Duration{time.Second, time.Second, 50 * time.Millisecond, 50 * time.Millisecond}, nil, nil)
	if line != "ac" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

// Burst state is carried from one line to the next: what was queued behind a line that ended in a burst is part of the burst, whether or not it was
// already in the program's buffer, and so is what is queued when the first prompt is drawn.
func TestWhatIsQueuedBehindALineThatEndedInABurstIsNotRunByItsEnter(t *testing.T) {
	two := func(chunks []string, steps []time.Duration) (string, error, string, error) {
		clk := &fakeClock{t: time.Unix(1_000_000, 0)}
		e := &Editor{In: bufio.NewReader(&stepsReader{chunks: chunks, steps: steps, clk: clk}), Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
		a, errA := e.ReadLine("> ")
		b, errB := e.ReadLine("> ")
		return a, errA, b, errB
	}
	// a second read, already queued
	a, _, b, errB := two([]string{"a\r", "rollback 3\r"}, []time.Duration{2 * time.Second, 0})
	if a != "a" || b != "" || !errors.Is(errB, io.EOF) {
		t.Errorf("%q %q %v", a, b, errB)
	}
	// queued before the first prompt
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{"rollback 3\r"}, steps: []time.Duration{0}, clk: clk}), Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	if line, err := e.ReadLine("> "); line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("%q %v", line, err)
	}
	// a person's slow Enter, then a person's line
	a, errA, b, errB := two([]string{"a", "\r", "rollback 3", "\r"}, []time.Duration{2 * time.Second, time.Second, 2 * time.Second, time.Second})
	if a != "a" || errA != nil || b != "rollback 3" || errB != nil {
		t.Errorf("%q %v %q %v", a, errA, b, errB)
	}
}

func TestAFastLineFeedCarriesTheBurstToo(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{"a\n", "rollback 3\n"}, steps: []time.Duration{2 * time.Second, 0}, clk: clk}), Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	_, _ = e.ReadLine("> ")
	if b, err := e.ReadLine("> "); b != "" || !errors.Is(err, io.EOF) {
		t.Errorf("%q %v", b, err)
	}
}

// An Enter that starts a burst does not make the line behind it calm: what is still queued in the terminal (not yet read into the buffer) is part of
// the burst.
func TestAnEnterThatStartsABurstDoesNotMakeTheNextLineCalm(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{"\r", "rollback 3\r"}, steps: []time.Duration{2 * time.Second, 0}, clk: clk}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk.now, Pending: func() int { return 11 }}
	_, _ = e.ReadLine("> ")
	if b, err := e.ReadLine("> "); b != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line queued behind a slow Enter was run: %q %v", b, err)
	}
	// with nothing queued (a person's Enter), the next line is a person's
	clk2 := &fakeClock{t: time.Unix(1_000_000, 0)}
	e = &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{"\r", "rollback 3", "\r"}, steps: []time.Duration{2 * time.Second, 2 * time.Second, time.Second}, clk: clk2}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk2.now, Pending: func() int { return 0 }}
	_, _ = e.ReadLine("> ")
	if b, err := e.ReadLine("> "); b != "rollback 3" || err != nil {
		t.Errorf("%q %v", b, err)
	}
	// a bracketed paste on a terminal that does not strip escapes, a stalled Enter, and the next line queued
	clk3 := &fakeClock{t: time.Unix(1_000_000, 0)}
	e = &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{pasteStart + "x" + pasteEnd, "\r", "rollback 3\r"}, steps: []time.Duration{2 * time.Second, 200 * time.Millisecond, 0}, clk: clk3}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk3.now, Pending: func() int { return 11 }}
	if a, err := e.ReadLine("> "); a != "x" || err != nil {
		t.Errorf("%q %v", a, err)
	}
	if b, err := e.ReadLine("> "); b != "" || !errors.Is(err, io.EOF) {
		t.Errorf("one stall ran two commands: %q %v", b, err)
	}
}

// A line that was not trusted does not leave the input calm when its Enter was stalled and the terminal had nothing queued at that instant: the rest of
// a paste may still be in transit.
func TestAStalledEnterOnAnUntrustedLineDoesNotLeaveTheInputCalm(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{pasteStart + "x" + pasteEnd, "\n", "rollback 3\n"}, steps: []time.Duration{2 * time.Second, 200 * time.Millisecond, 0}, clk: clk}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk.now, Pending: func() int { return 0 }}
	if a, err := e.ReadLine("> "); a != "x" || err != nil {
		t.Errorf("%q %v", a, err)
	}
	if b, err := e.ReadLine("> "); b != "" || !errors.Is(err, io.EOF) {
		t.Errorf("one stall ran two commands: %q %v", b, err)
	}
}

// What is already in the program's buffer when a line starts marks the line on its own: a slow Enter at the start of a read that also holds the next line
// leaves nothing queued in the terminal.
func TestWhatIsAlreadyInTheBufferWhenALineStartsMarksTheLine(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{In: bufio.NewReader(&stepsReader{chunks: []string{"\rrollback 3\r"}, steps: []time.Duration{2 * time.Second}, clk: clk}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk.now, Pending: func() int { return 0 }}
	_, _ = e.ReadLine("> ")
	if b, err := e.ReadLine("> "); b != "" || !errors.Is(err, io.EOF) {
		t.Errorf("%q %v", b, err)
	}
}
