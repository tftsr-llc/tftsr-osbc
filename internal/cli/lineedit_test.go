// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// regexpEditorEscapes are the only escape sequences the editor writes: erase to the end of the line, and cursor right.
var regexpEditorEscapes = regexp.MustCompile("\x1b\\[(\\?(2004[hl]|1004l)|[0-9]*[CK])")

const (
	esc   = "\x1b"
	up    = esc + "[A"
	down  = esc + "[B"
	right = esc + "[C"
	left  = esc + "[D"
	home  = esc + "[H"
	end   = esc + "[F"
	del   = esc + "[3~"
)

// fakeClock is the editor's clock in a test; steppedReader moves it before every read of the terminal, which is how long the user (or the
// terminal) took to send the next bytes.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

type steppedReader struct {
	r    io.Reader
	clk  *fakeClock
	step time.Duration
}

func (s *steppedReader) Read(p []byte) (int, error) {
	s.clk.t = s.clk.t.Add(s.step)
	return s.r.Read(p)
}

// chunkReader gives the chunks one at a time, a read for each.
type chunkReader struct{ chunks []string }

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	c.chunks[0] = c.chunks[0][n:]
	if c.chunks[0] == "" {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

// typeKeys feeds keys one at a time, a second apart, as a person types them, to an editor with the given completion and history, and returns
// what ReadLine returned, what was drawn and the error.
func typeKeys(t *testing.T, keys string, complete func(string) (int, []string), h *History) (string, string, error) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	return feedAt(&steppedReader{r: iotest.OneByteReader(strings.NewReader(keys)), clk: clk, step: time.Second}, clk, complete, h)
}

// pasteKeys is typeKeys for keys that arrive together, as a paste does: in one read, with no time between them, after a long idle.
func pasteKeys(t *testing.T, keys string, complete func(string) (int, []string), h *History) (string, string, error) {
	t.Helper()
	return withSteps(t, []string{keys}, []time.Duration{2 * time.Second}, complete, h) // after the idle a paste always comes after
}

// chunkKeys gives the chunks in a read each, step apart: a paste that reaches the program in pieces (step of a few milliseconds), or text and
// then a person's own key a moment later (step of a second).
func chunkKeys(t *testing.T, chunks []string, step time.Duration, complete func(string) (int, []string), h *History) (string, string, error) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	return feedAt(&steppedReader{r: &chunkReader{chunks: append([]string(nil), chunks...)}, clk: clk, step: step}, clk, complete, h)
}

func feedAt(r io.Reader, clk *fakeClock, complete func(string) (int, []string), h *History) (string, string, error) {
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(r), Out: &out, Width: func() int { return 80 }, Complete: complete, History: h, now: clk.now}
	line, err := e.ReadLine("osbc# ")
	return line, out.String(), err
}

func TestTypingAndEnter(t *testing.T) {
	for name, keys := range map[string]string{"carriage return": "show status\r", "line feed": "show status\n"} {
		line, drawn, err := typeKeys(t, keys, nil, nil)
		if line != "show status" || err != nil || !strings.HasSuffix(drawn, "\r\n") {
			t.Errorf("%s: %q %v %q", name, line, err, drawn)
		}
	}
	if line, _, _ := typeKeys(t, "héllo wörld ñandú\r", nil, nil); line != "héllo wörld ñandú" {
		t.Errorf("UTF-8: %q", line)
	}
}

func TestACarriageReturnLineFeedPairIsOneEnter(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	in := bufio.NewReader(&stepsReader{chunks: []string{"first\r\nsecond", "\r"}, steps: []time.Duration{2 * time.Second, time.Second}, clk: clk})
	e := &Editor{calm: true, In: in, Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	a, _ := e.ReadLine("> ")
	b, _ := e.ReadLine("> ")
	if a != "first" || b != "second" {
		t.Errorf("%q %q", a, b)
	}
}

func TestEditingKeys(t *testing.T) {
	cases := map[string]struct{ keys, want string }{
		"backspace":             {"abc\x7f\r", "ab"},
		"ctrl-h":                {"abc\x08\r", "ab"},
		"backspace at start":    {"\x7f\x7fabc\r", "abc"},
		"left and insert":       {"ac" + left + "b\r", "abc"},
		"home and insert":       {"bc" + home + "a\r", "abc"},
		"ctrl-a and ctrl-e":     {"bc\x01a\x05d\r", "abcd"},
		"end":                   {"ab" + left + left + end + "c\r", "abc"},
		"right at the end":      {"ab" + right + right + "c\r", "abc"},
		"delete":                {"abcd" + left + left + del + "\r", "abd"},
		"delete at the end":     {"ab" + del + "\r", "ab"},
		"ctrl-d deletes":        {"abc" + left + "\x04\r", "ab"},
		"ctrl-k":                {"abcdef" + left + left + left + "\x0b\r", "abc"},
		"ctrl-u":                {"abcdef\x15xyz\r", "xyz"},
		"ctrl-w":                {"show config running\x17\r", "show config "},
		"ctrl-w with spaces":    {"abc   \x17\r", ""},
		"ctrl-b and ctrl-f":     {"ac\x02b\x06d\r", "abcd"},
		"ctrl-t is not an edit": {"ab\x14c\r", "abc"},
		"home sequence 1~":      {"bc" + esc + "[1~a\r", "abc"},
		"end sequence 4~":       {"ab" + esc + "[1~" + esc + "[4~c\r", "abc"},
		"home sequence OH":      {"bc" + esc + "OHa\r", "abc"},
		"application keys":      {"ac" + esc + "OD" + "b" + esc + "OC\r", "abc"},
	}
	for name, c := range cases {
		if line, _, _ := typeKeys(t, c.keys, nil, nil); line != c.want {
			t.Errorf("%s: got %q, want %q", name, line, c.want)
		}
	}
}

// What a paste or a hostile program on the other end of a terminal can send is never inserted as control text, and never drawn.
func TestControlsAndUnknownSequencesAreDroppedAndNeverDrawn(t *testing.T) {
	keys := "a" + esc + "[31m" + "b" + esc + "[2J" + "c" + "\x00\x07\x1a\x1c\x1d\x1e\x1f" + "d" + esc + "]52;c;eA==\x07" + "e" + "\u202e" + "f" + "\u200b" + "g\r"
	line, drawn, _ := typeKeys(t, keys, nil, nil)
	for _, r := range line {
		if r < 0x20 || r == 0x7f || (r >= 0x202a && r <= 0x202e) || r == 0x200b {
			t.Errorf("the line holds %U: %q", r, line)
		}
	}
	// the body of the operating-system command is dropped with it; the controls and the invisible characters are gone
	if line != "abcdefg" {
		t.Errorf("%q", line)
	}
	// the drawing holds only the editor's own escape sequences: erase to the end of the line, and cursor right
	stripped := regexpEditorEscapes.ReplaceAllString(drawn, "")
	if strings.ContainsAny(stripped, "\x1b\x07\x00") {
		t.Errorf("a control character reached the terminal: %q", drawn)
	}
	if strings.Contains(drawn, "[31m") || strings.Contains(drawn, "[2J") || strings.Contains(drawn, esc+"]") {
		t.Errorf("a pasted sequence was echoed: %q", drawn)
	}
}

func TestUpAndDownWalkTheHistoryAndKeepTheDraft(t *testing.T) {
	fresh := func() *History { // every line entered goes to the history: each case starts from its own
		h, _ := LoadHistory("", 100)
		for _, l := range []string{"one", "two", "three"} {
			_ = h.Add(l)
		}
		return h
	}
	cases := map[string]struct{ keys, want string }{
		"up":                {up + "\r", "three"},
		"up up":             {up + up + "\r", "two"},
		"up to the oldest":  {up + up + up + up + up + "\r", "one"},
		"up down":           {up + up + down + "\r", "three"},
		"down past newest":  {up + down + down + "\r", ""},
		"draft comes back":  {"par" + up + up + down + down + "\r", "par"},
		"edit a recalled":   {up + "\x7f\x7f" + "x\r", "thrx"},
		"ctrl-p and ctrl-n": {"\x10\x10\x0e\r", "three"},
	}
	for name, c := range cases {
		if line, _, _ := typeKeys(t, c.keys, nil, fresh()); line != c.want {
			t.Errorf("%s: got %q, want %q", name, line, c.want)
		}
	}
	// with no history the keys do nothing
	if line, _, _ := typeKeys(t, "ab"+up+down+"\r", nil, nil); line != "ab" {
		t.Errorf("%q", line)
	}
}

func TestAnEnteredLineGoesToTheHistory(t *testing.T) {
	h, _ := LoadHistory("", 100)
	for _, keys := range []string{"show status\r", "\r", " secret\r"} {
		if _, _, err := typeKeys(t, keys, nil, h); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.Items(); len(got) != 1 || got[0] != "show status" {
		t.Errorf("%q", got)
	}
}

func completeFrom(words ...string) func(string) (int, []string) {
	return func(before string) (int, []string) {
		i := strings.LastIndex(before, " ") + 1
		cur := before[i:]
		var c []string
		for _, w := range words {
			if strings.HasPrefix(w, cur) {
				c = append(c, w)
			}
		}
		return len([]rune(before[:i])), c
	}
}

func TestTabCompletes(t *testing.T) {
	complete := completeFrom("status", "whoami", "config.", "listen.address", "listen.udp_port", "trunks[")
	cases := map[string]struct{ keys, want string }{
		"one candidate gets a space":                      {"show st\t\r", "show status "},
		"nothing to complete":                             {"show zz\t\r", "show zz"},
		"a dot is a place to go on":                       {"show conf\t\r", "show config."},
		"a bracket is too":                                {"show tr\t\r", "show trunks["},
		"the common part":                                 {"show li\t\r", "show listen."},
		"completes in the middle":                         {"show st more" + strings.Repeat(left, 5) + "\t\r", "show status  more"},
		"tab on an empty word lists, then keeps the line": {"show \t\r", "show "},
	}
	for name, c := range cases {
		if line, _, _ := typeKeys(t, c.keys, complete, nil); line != c.want {
			t.Errorf("%s: got %q, want %q", name, line, c.want)
		}
	}
}

func TestTabListsTheCandidatesWhenThereIsNothingMoreToAdd(t *testing.T) {
	complete := completeFrom("listen.address", "listen.udp_port", "listen.tcp_port")
	line, drawn, _ := typeKeys(t, "set listen.\t\t\r", complete, nil)
	if line != "set listen." {
		t.Errorf("%q", line)
	}
	for _, want := range []string{"listen.address", "listen.udp_port", "listen.tcp_port"} {
		if !strings.Contains(drawn, want) {
			t.Errorf("%q is not listed: %q", want, drawn)
		}
	}
	// the first tab extends to what the candidates share
	line, _, _ = typeKeys(t, "set listen.u\t\r", complete, nil)
	if line != "set listen.udp_port " {
		t.Errorf("%q", line)
	}
	line, _, _ = typeKeys(t, "set l\t\r", complete, nil)
	if line != "set listen." {
		t.Errorf("%q", line)
	}
}

func TestACandidateWithAControlCharacterIsNeverOffered(t *testing.T) {
	complete := func(string) (int, []string) {
		return 0, []string{"ok", "evil" + esc + "[2J", "bad\u202ename", "zero\u200bwidth"}
	}
	line, drawn, _ := typeKeys(t, "\t\t\r", complete, nil)
	if line != "ok " {
		t.Errorf("only the clean candidate is left: %q", line)
	}
	for _, bad := range []string{"[2J", "\u202e", "\u200b"} {
		if strings.Contains(drawn, bad) {
			t.Errorf("%q reached the terminal: %q", bad, drawn)
		}
	}
}

func TestEndOfInput(t *testing.T) {
	if line, _, err := typeKeys(t, "\x04", nil, nil); line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("ctrl-d on an empty line: %q %v", line, err)
	}
	if line, _, err := typeKeys(t, "show st", nil, nil); line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("a line the input ended in the middle of is not run: %q %v", line, err)
	}
	if line, _, err := typeKeys(t, "", nil, nil); line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("%q %v", line, err)
	}
}

func TestTheTerminalIsMadeReadyAndPutBackWhateverHappens(t *testing.T) {
	for _, keys := range []string{"x\r", "", "\x04"} {
		var ready, restored int
		var out bytes.Buffer
		e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader(keys)), Out: &out, Width: func() int { return 80 },
			Raw: func() (func(), error) { ready++; return func() { restored++ }, nil }}
		_, _ = e.ReadLine("> ")
		if ready != 1 || restored != 1 {
			t.Errorf("%q: ready %d, restored %d", keys, ready, restored)
		}
	}
	// a terminal that cannot be made ready gives plain lines, not a half-working editor (TestATerminalThatCannotBeMadeReadyFallsBackToPlainLines)
}

func TestALongLineScrollsAndNeverWrapsTheTerminal(t *testing.T) {
	var out bytes.Buffer
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader(strings.Repeat("abcdefghij", 8) + "\r")), Out: &out, Width: func() int { return 30 }}
	line, _ := e.ReadLine("osbc# ")
	if line != strings.Repeat("abcdefghij", 8) {
		t.Errorf("the line itself is kept whole: %q", line)
	}
	for _, seg := range strings.Split(out.String(), "\r") {
		visible := regexpEditorEscapes.ReplaceAllString(seg, "")
		if len([]rune(visible)) > 29 {
			t.Errorf("a redraw is %d columns wide on a terminal of 30: %q", len([]rune(visible)), visible)
		}
	}
}

func TestALineOverTheLimitIsRefusedWholeAndTheBellRingsOnce(t *testing.T) {
	line, drawn, err := pasteKeys(t, strings.Repeat("a", maxLine+100000)+"\r", nil, nil)
	if !errors.Is(err, ErrLineTooLong) || line != "" {
		t.Errorf("a line that did not fit must be refused, not run in part: %d bytes, %v", len(line), err)
	}
	if n := strings.Count(drawn, "\a"); n != 1 {
		t.Errorf("the bell rang %d times", n)
	}
	// the next line is read as usual
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	e := &Editor{calm: true, In: bufio.NewReader(&stepsReader{chunks: []string{strings.Repeat("a", maxLine+1) + "\rshow status", "\r"}, steps: []time.Duration{2 * time.Second, time.Second}, clk: clk}),
		Out: io.Discard, Width: func() int { return 80 }, now: clk.now}
	if _, err := e.ReadLine("> "); !errors.Is(err, ErrLineTooLong) {
		t.Fatal(err)
	}
	if line, err := e.ReadLine("> "); line != "show status" || err != nil {
		t.Errorf("%q %v", line, err)
	}
}

func TestTheWidthOfTheTerminalIsReadAtEveryLine(t *testing.T) {
	n := 0
	e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("a\rb\r")), Out: io.Discard, Width: func() int { n++; return 80 }}
	_, _ = e.ReadLine("> ")
	_, _ = e.ReadLine("> ")
	if n < 2 {
		t.Errorf("the width was asked %d times", n)
	}
	// a terminal that reports no width, or an absurd one, still gives a usable editor
	for _, w := range []int{0, -3, 1, 5, 100000} {
		e := &Editor{calm: true, In: bufio.NewReader(strings.NewReader("show status\r")), Out: io.Discard, Width: func() int { return w }}
		if line, _ := e.ReadLine("osbc# "); line != "show status" {
			t.Errorf("width %d: %q", w, line)
		}
	}
}

// A paste arrives in one piece: the line is drawn once it is all in, not once for every character.
func TestAPasteIsDrawnOnceAndNotForEveryCharacter(t *testing.T) {
	_, drawn, _ := pasteKeys(t, strings.Repeat("show status ", 40)+"\r", nil, nil)
	if n := strings.Count(drawn, "\x1b[K"); n > 4 {
		t.Errorf("the line was drawn %d times for one paste", n)
	}
}
