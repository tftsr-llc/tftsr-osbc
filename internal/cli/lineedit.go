// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Editor reads one line from a terminal with the editing keys people expect: the arrows, Home and End, Backspace and Delete, Ctrl-A, E, K, U
// and W, Up and Down through the history, and Tab to complete. It reads bytes from In, the shell's one reader of standard input, while the
// terminal is in a mode that gives every key at once (Raw makes it so and puts it back).
//
// What reaches the terminal is only the editor's own output: the prompt, the line (with a < or > where text is scrolled out of sight), the bell,
// the sequences that erase to the end of the line and move the cursor right, and those that switch bracketed paste on and off and focus reports
// off. What is typed or pasted is never sent back as it came: a control character, an unknown escape sequence and every character outside
// typableRanges is dropped, so that a paste cannot move the cursor, forge a line, hide text or put the display out of step with the line.
//
// Pastes. Where the terminal supports bracketed paste (almost every one does) what lies between its marks is text and nothing else: only its
// first line is kept, and the line waits for the user's own Enter. A terminal that strips escape sequences and controls from pastes (xterm,
// kitty, iTerm2, VTE and most others do) makes that complete. For one that does not, a hostile text can hold the end mark, a control code or an
// escape sequence itself, and time cannot tell a slow paste from a person; so the editor takes these as proof that the paste is hostile: a
// control code or an escape inside a paste, and any byte but Enter less than quietGap behind the end mark (a terminal sends nothing there; a
// person is slower; an Enter there, which a paste-and-Enter macro sends, is only refused with the bell). The line is then dropped, the input
// queue is flushed and everything is thrown away until the input has been quiet for drainQuiet, whatever the gaps inside it, and the user is
// told. Where bracketed paste is not supported nothing marks a paste: the same timing is all there is, a best effort: the single-byte control keys
// (Ctrl-A, B, D, E, F, K, N, P, U, W and Tab) are ignored in a burst (the bell says so; a fast typist presses the key again), a burst of escape
// keys (the arrows, Home, End, Delete) acts but makes the line untrusted, and so does a bracketed paste, any byte that follows a control or escape key at once, and every line after the first of a burst (what is queued in the terminal when a line ends in a burst, or arrives less than quietGap after the prompt, is part of it, read or not; what arrives after a longer gap is taken as typing): an Enter that comes in a burst is not honoured
// on such a line (the bell rings), the person presses Enter after a pause. A paste that ends in a line break on a line that is not untrusted
// still ends the line, as it does in any shell without bracketed paste. A paste made while a command runs is not marked (the terminal is back in
// its normal mode): its lines are typed-ahead input.
//
// A line longer than the terminal scrolls sideways instead of wrapping, so that redrawing one line is enough. A line over maxLine bytes is
// refused as a whole (ErrLineTooLong), never run in part. The line a reader ended in the middle of is not run.
type Editor struct {
	In  *bufio.Reader
	Out io.Writer
	// Width gives the width of the terminal in columns, asked for every line; nil means 80.
	Width func() int
	// Raw makes the terminal give every key as it is typed, without echo and without the terminal's own signal keys, and returns what puts it
	// back; nil does nothing (a test). If it fails the editor reads plain lines and says so once.
	Raw func() (restore func(), err error)
	// Complete gets the text before the cursor and returns where the word to complete starts (a count of characters) and what it may become.
	Complete func(before string) (start int, candidates []string)
	History  *History
	// Flush throws away what the terminal has received and nobody has read; called when a paste is found hostile. nil does nothing.
	Flush func()
	// Pending gives the number of bytes the terminal has received and nobody has read; nil means none. It is asked when a line ends, so that what is
	// queued behind a line that was ended at the start of a burst is not taken as a person's typing.
	// Below zero: it is not known, and something may be there.
	Pending func() int
	// Distrust says that the next line may be the rest of what was pasted into a question: an Enter that comes in a burst does not run it, however the line came. The person is told,
	// and presses Enter after a look. It ends with the first line that is not empty.
	Distrust bool

	plain    bool             // the terminal could not be made ready: plain lines
	now      func() time.Time // the clock; nil means time.Now (a test moves it)
	calm     bool             // the last line was trusted and ended with a person's Enter, after a pause, with nothing queued behind it; until then (and at the start) what is queued behind a line is part of its burst
	draining bool             // a hostile paste was found: everything is dropped until the input has been quiet for drainQuiet
}

// quietGap is the time between two bytes under which they are taken to be part of one burst (a paste), not two keys typed by a person. It is a
// hint, not a proof: a paste over a slow link has gaps longer than it, and a fast typist has keys closer than it (a held key repeats every 30 ms).
// What matters is decided without it: a control code in a bracketed paste, and any byte right behind its end mark, are proof; drainQuiet is how
// long the input must be quiet before the editor trusts it again after such a proof.
const (
	quietGap   = 100 * time.Millisecond
	drainQuiet = time.Second
)

func (e *Editor) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// LineReader is what the shell reads its commands from at a terminal.
type LineReader interface {
	ReadLine(prompt string) (string, error)
}

// The terminal that is in the editor's (or the password prompt's) mode right now, so that a signal handler that is about to end the process
// (os.Exit skips deferred calls) can put it back.
var (
	termMu      sync.Mutex
	termRestore func()
	terminating bool // RestoreTerminal was called for an exit: the terminal is not taken again
)

func registerTerminal(back func()) {
	termMu.Lock()
	termRestore = back
	termMu.Unlock()
}

// errTerminating says the process is exiting: the terminal is not taken.
var errTerminating = errors.New("the shell is exiting")

// takeTerminal changes the terminal with raw and registers how to put it back (restore, then after), in one step under the lock that
// RestoreTerminal takes: an exit that has begun is refused, and one that begins later finds the terminal registered. So the process never exits
// with a terminal that was taken and not put back.
func takeTerminal(raw func() (func(), error), after func()) (func(), error) {
	termMu.Lock()
	defer termMu.Unlock()
	if terminating {
		return nil, errTerminating
	}
	restore, err := raw()
	if err != nil {
		return nil, err
	}
	var once sync.Once
	back := func() {
		once.Do(func() {
			restore() // first: a write to a stopped terminal would hold the restore behind it
			if after != nil {
				after()
			}
		})
	}
	termRestore = back
	return back, nil
}

func clearTerminal() { registerTerminal(nil) }

// TakeTerminal changes the terminal with change (EchoOff, RawMode) for a time in which the process may end: RestoreTerminal puts it back then. It is refused when the end has begun.
func TakeTerminal(change func() (func(), error)) (func(), error) {
	back, err := takeTerminal(change, nil)
	if err != nil {
		return nil, err
	}
	return func() { back(); clearTerminal() }, nil
}

func isTerminating() bool {
	termMu.Lock()
	defer termMu.Unlock()
	return terminating
}

func activeTerminal() bool {
	termMu.Lock()
	defer termMu.Unlock()
	return termRestore != nil
}

// RestoreTerminal puts the terminal back the way it was before the editor or a password prompt changed it. It is for the handler of a signal
// that ends the process; it may be called at any time and any number of times.
func RestoreTerminal() {
	termMu.Lock()
	f := termRestore
	termRestore = nil
	terminating = true // between this and the exit the shell must not put the terminal in the editor's mode again
	termMu.Unlock()
	if f != nil {
		f()
	}
}

type editState struct {
	e        *Editor
	prompt   []rune
	width    int
	buf      []rune
	size     int // the bytes of buf
	pos      int
	hist     int
	draft    string
	inPaste  bool
	overflow bool
	// pasteStop: a line break was seen in the paste, so the rest of it is dropped (only the first line of a paste is kept); pasteWarned: the
	// bell rang for it.
	pasteStop, pasteWarned bool
	lastGap, backGap       time.Duration // how long the editor waited for the last byte it read, and for the one it gave back
	hasBack                bool          // the next byte read is one that was given back
	afterKey               bool          // the last byte was a control or escape key (not Enter, not Backspace): what follows it at once is a burst's; ReadLine also starts it as !e.calm
	// guard: a paste has just ended, so what follows it close behind (less than quietGap after the byte before) is only text. draftOverflow:
	// the line saved when the history was entered had overflowed.
	guard, draftOverflow bool
	// suspect: this line holds bracketed-pasted text, a key was ignored or an escape key came in a burst, a byte followed a control or escape key at once,
	// it started with what was left of a burst, or a hostile paste was found: it is not what a person typed, so an Enter that comes in a burst
	// does not run it (the person presses Enter, after a pause, and sees what runs).
	suspect bool
	told    bool // the person knows why the line stands there (Editor.Distrust)
}

const restOfAPaste = "the rest of what was pasted"

const (
	pasteOn  = "\x1b[?2004h"
	pasteOff = "\x1b[?2004l"
	// focusOff switches off focus reports (ESC [ I and ESC [ O), which another program may have left on.
	focusOff = "\x1b[?1004l"
	// maxEscString bounds an operating-system command or the like that is read to its end and dropped.
	maxEscString = 4096
	// maxListed bounds the candidates a Tab lists.
	maxListed = 200
)

// ReadLine shows prompt and returns what the user entered. The end of the input gives io.EOF and no line.
func (e *Editor) ReadLine(prompt string) (string, error) {
	if isTerminating() {
		return "", io.EOF
	}
	if e.Raw != nil && !e.plain {
		back, err := takeTerminal(func() (func(), error) {
			// under the lock an exit takes too: bracketed paste is switched on before the terminal is changed, so that an exit can never find the
			// terminal raw without it, and a write that blocks leaves the terminal as it was
			_, _ = io.WriteString(e.Out, pasteOn+focusOff)
			restore, err := e.Raw()
			if err != nil {
				_, _ = io.WriteString(e.Out, pasteOff)
			}
			return restore, err
		}, func() { _, _ = io.WriteString(e.Out, pasteOff) })
		switch {
		case errors.Is(err, errTerminating):
			return "", io.EOF
		case err != nil:
			e.plain = true
			_, _ = fmt.Fprintf(e.Out, "osbc-cli: line editing is not available (%v): reading plain lines\r\n", err)
		default:
			defer func() {
				back() // first: an exit that is restoring waits for this one to finish (sync.Once), and one that comes after finds it done
				clearTerminal()
			}()
		}
	}
	if e.plain {
		_, _ = fmt.Fprint(e.Out, prompt)
		line, err := ReadLine(e.In)
		for e.Distrust && err == nil && strings.TrimSpace(line) != "" { // nothing can be left standing here for the person
			_, _ = fmt.Fprint(e.Out, "This line may be "+restOfAPaste+": it was not run. Type it again.\n"+prompt)
			e.Distrust = e.In.Buffered() > 0 || e.Pending != nil && e.Pending() > 0 // a number that is never known must not hold every line
			line, err = ReadLine(e.In)
		}
		if err == nil && e.History != nil {
			_ = e.History.Add(line)
		}
		return line, err
	}
	st := &editState{e: e, prompt: []rune(prompt), width: e.columns()}
	st.suspect = e.In.Buffered() > 0 || e.Distrust // left over from the burst of the line before: nobody typed it a key at a time
	st.afterKey = !e.calm                          // queued behind a line that ended in a burst (or before the first prompt) is part of that burst, wherever it is queued
	if e.History != nil {
		st.hist = len(e.History.items)
	}
	st.redraw()
	return st.run()
}

func (e *Editor) columns() int {
	w := 80
	if e.Width != nil {
		w = e.Width()
	}
	switch {
	case w < 20:
		return 20
	case w > 1000:
		return 1000
	}
	return w
}

func (s *editState) write(t string) { _, _ = io.WriteString(s.e.Out, t) }

// readRune reads one character and says how long the editor waited for it: from the moment it began to wait (after whatever it had to do for the
// byte before: a redraw that is slow does not make a byte that was already waiting look late) to the moment the byte was there. A byte that was
// buffered is no wait at all. Every byte the editor reads goes through it, the bytes inside an escape sequence too. A byte given back by unread
// has the wait it had the first time.
func (s *editState) readRune() (rune, time.Duration, error) {
	if s.hasBack {
		s.hasBack = false
		r, _, err := s.e.In.ReadRune()
		return r, s.backGap, err
	}
	start := s.e.clock()
	r, _, err := s.e.In.ReadRune()
	if err != nil {
		return 0, 0, err
	}
	s.lastGap = s.e.clock().Sub(start)
	return r, s.lastGap, nil
}

// unread gives back the character just read.
func (s *editState) unread() {
	if s.e.In.UnreadRune() == nil {
		s.hasBack, s.backGap = true, s.lastGap
	}
}

// typableRanges are the characters a command is written in: ASCII, Latin, Greek and Cyrillic letters (with the Latin-1 punctuation and symbols), the
// general punctuation, currency signs, arrows and mathematical operators of a column each. Everything else (wide and fullwidth characters, emoji,
// right-to-left scripts, combining and invisible characters, other spaces) is refused, so that what is drawn is as wide as the line says and in the
// order it says. ASCII is one column everywhere; a terminal set to draw East Asian ambiguous characters double (a CJK locale option) draws some of
// the others wider, and the line then scrolls a little too late.
var typableRanges = [][2]rune{
	{0x20, 0x7e}, {0xa1, 0x24f}, {0x370, 0x3ff}, {0x400, 0x52f}, {0x1e00, 0x1eff}, {0x1f00, 0x1fff},
	{0x2010, 0x2027}, {0x2030, 0x205e}, {0x20a0, 0x20bf}, {0x2190, 0x21ff}, {0x2200, 0x22ff},
}

// typable says whether r may be put in a line: an assigned graphic character of one column from typableRanges that does not combine with the one
// before it.
func typable(r rune) bool {
	if r == utf8.RuneError || !unicode.IsGraphic(r) || invisible(r) || unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc) {
		return false
	}
	if unicode.Is(unicode.Zs, r) && r != ' ' {
		return false
	}
	for _, rg := range typableRanges {
		if r >= rg[0] && r <= rg[1] {
			return true
		}
	}
	return false
}

// ignoredInABurst are the single-byte keys that do nothing when more bytes are already waiting (a paste): Ctrl-A, B, D, E, F, K, N, P, U, W and Tab.
func ignoredInABurst(r rune) bool {
	switch r {
	case 0x01, 0x02, 0x04, 0x05, 0x06, 0x09, 0x0b, 0x0e, 0x10, 0x15, 0x17:
		return true
	}
	return false
}

func (s *editState) run() (string, error) {
	in := s.e.In
	for {
		together := in.Buffered() > 0 && !s.hasBack // already there with the byte before it: one burst, whatever the clock says
		r, gap, err := s.readRune()
		if err != nil {
			if len(s.buf) > 0 {
				s.redraw()
				s.write("\r\n")
			}
			return "", err // a line the input ended in the middle of is not run
		}
		fast := gap < quietGap || together // close behind the byte before: a burst, not a person's key
		if s.e.draining {
			if gap < drainQuiet || together {
				continue // a hostile paste is still arriving: dropped, whatever it is
			}
			s.e.draining = false
		}
		if !fast {
			s.guard = false // a pause: whatever comes now is a person's
		}
		if fast && s.afterKey {
			s.suspect = true // the key that starts a burst comes after the idle, so it is not fast; what follows it at once is
		}
		s.afterKey = false
		switch {
		case s.inPaste:
			s.pasted(r)
		case s.guard && (r == '\r' || r == '\n'):
			s.write("\a") // a person's Enter right behind a paste (a macro, a fast key): not honoured, the line waits for another
		case s.guard:
			s.hostile("input arrived right behind a paste, and was dropped") // a terminal sends nothing else close behind the end mark
		default:
			burst := fast
			switch {
			case burst && ignoredInABurst(r):
				s.suspect = true
				s.write("\a") // not done: a person presses it again
			case (r == '\r' || r == '\n') && fast && s.suspect:
				s.write("\a") // an Enter in a burst does not run a line that is not trusted: a person presses it, after a pause
				if s.e.Distrust && !s.told && len(s.buf) > 0 {
					s.told = true
					s.write("\r\nThis line may be " + restOfAPaste + ". Look at it: Enter runs it, Ctrl-C drops it.\r\n")
				}
			case r == '\r':
				if in.Buffered() > 0 {
					if b, _ := in.Peek(1); len(b) == 1 && b[0] == '\n' {
						_, _ = in.ReadByte()
					}
				}
				s.e.calm = s.calmAfter(fast)
				return s.finish()
			case r == '\n':
				s.e.calm = s.calmAfter(fast)
				return s.finish()
			case r == 0x04: // Ctrl-D: the end of the input on an empty line, delete otherwise
				if len(s.buf) == 0 {
					s.write("\r\n")
					return "", io.EOF
				}
				s.deleteAt()
			case r == 0x1b:
				if burst {
					s.suspect = true // the arrows, Home, End and Delete are keys too: a burst of them does not get its Enter
				}
				if err := s.escape(); err != nil {
					return "", err
				}
			case r == 0x01:
				s.pos = 0
			case r == 0x05:
				s.pos = len(s.buf)
			case r == 0x02:
				s.left()
			case r == 0x06:
				s.right()
			case r == 0x08 || r == 0x7f:
				s.backspace()
			case r == 0x0b:
				s.setBuf(s.buf[:s.pos], s.pos)
			case r == 0x15:
				s.setBuf(s.buf[s.pos:], 0)
			case r == 0x17:
				s.killWord()
			case r == 0x10:
				s.older()
			case r == 0x0e:
				s.newer()
			case r == 0x03: // Ctrl-C: the line is dropped and the prompt comes again; nothing is run
				s.cancel()
			case r == 0x09:
				s.complete()
			case typable(r):
				s.insert(r)
			}
			s.afterKey = r < 0x20 && r != '\r' && r != '\n' && r != 0x08 // a control or escape key (Backspace is the safe direction)
		}
		if in.Buffered() == 0 { // a paste is drawn once, when it is all in
			s.redraw()
		}
	}
}

// pasted handles one character of a bracketed paste: text and nothing else. The mark that ends it is the only escape sequence looked for; any
// other escape, and any control code (Ctrl-C included, whoever pressed it: a stuck paste is left this way too), proves the paste hostile (hostile).
// Only the first line of a paste is kept: at its first line break the rest is dropped (one bell says so), so a paste of several lines never puts
// the later ones on the command line, where a password pasted after a command would be shown.
func (s *editState) pasted(r rune) {
	in := s.e.In
	switch {
	case r == 0x1b:
		if b, err := in.Peek(5); err == nil && string(b) == "[201~" {
			for i := 0; i < 5; i++ { // read like every other byte: the time behind the mark is measured from its last byte
				_, _, _ = s.readRune()
			}
			s.endPaste()
			s.guard = true
		} else {
			s.hostile("a paste held control codes and was dropped")
		}
	case r == '\r' || r == '\n':
		if len(s.buf) > 0 {
			s.pasteStop = true
		}
	case r == '\t': // dropped
	case r < 0x20 || r == 0x7f:
		s.hostile("a paste held control codes and was dropped")
	case typable(r):
		if s.pasteStop {
			if !s.pasteWarned {
				s.pasteWarned = true
				s.write("\a")
			}
			return
		}
		s.insert(r)
	}
}

// hostile is what is done when a paste is found to hold what only an attack (or a broken terminal) puts in one: the line is dropped, the input
// queue is flushed, and the editor drops everything, what it has already read included, until the input has been quiet for
// drainQuiet, so that the rest of the paste, however slowly it comes, runs nothing. The user is told, without a word of what was pasted.
func (s *editState) hostile(why string) {
	s.write("\a\r\n(osbc-cli: " + why + ")\r\n")
	s.setBuf(nil, 0)
	s.endPaste()
	s.guard = false
	s.suspect = true // what follows on this line is not trusted to an Enter in a burst
	s.e.draining = true
	if h := s.e.History; h != nil {
		s.hist = len(h.items)
	}
	if s.e.Flush != nil {
		s.e.Flush()
	}
	s.redraw()
}

func (s *editState) endPaste() {
	s.inPaste, s.pasteStop, s.pasteWarned = false, false, false
}

// cancel drops the line (Ctrl-C): ^C is shown, the prompt comes again, and nothing typed so far is run by the Enter that follows.
func (s *editState) cancel() {
	s.write("^C\r\n")
	s.told = false // the next line is held too, and is another one
	s.setBuf(nil, 0)
	if h := s.e.History; h != nil {
		s.hist = len(h.items)
	}
}

// calmAfter says whether the Enter that ends a line leaves the input calm: a person's Enter (not in a burst) on a line that was trusted, with nothing
// queued in the terminal behind it (what is in the program's buffer marks the next line on its own). Anything queued came with the line, or is typed
// ahead, which waits for an Enter after a pause. What is still in transit when the line ends (a later network packet, a paste the terminal writes in
// pieces) is judged by its own timing: if it arrives after a gap, it is taken as typing.
func (s *editState) calmAfter(fast bool) bool {
	return !fast && !s.suspect && (s.e.Pending == nil || s.e.Pending() == 0)
}

func (s *editState) finish() (string, error) {
	s.redraw()
	s.write("\r\n")
	if s.overflow {
		return "", ErrLineTooLong
	}
	line := string(s.buf)
	if strings.TrimSpace(line) != "" {
		s.e.Distrust = false
	}
	if s.e.History != nil {
		_ = s.e.History.Add(line)
	}
	return line, nil
}

// setBuf replaces the line with the runes given (copied) and puts the cursor at pos.
func (s *editState) setBuf(r []rune, pos int) {
	if len(r) == 0 {
		s.overflow = false // a cleared line starts again
	}
	s.buf = append([]rune(nil), r...)
	s.size = len(string(s.buf))
	s.pos = pos
}

func (s *editState) insert(r rune) {
	if s.size+utf8.RuneLen(r) > maxLine {
		if !s.overflow {
			s.overflow = true
			s.write("\a")
		}
		return
	}
	s.buf = append(s.buf, 0)
	copy(s.buf[s.pos+1:], s.buf[s.pos:])
	s.buf[s.pos] = r
	s.pos++
	s.size += utf8.RuneLen(r)
}

func (s *editState) backspace() {
	if s.pos == 0 {
		return
	}
	s.size -= utf8.RuneLen(s.buf[s.pos-1])
	s.buf = append(s.buf[:s.pos-1], s.buf[s.pos:]...)
	s.pos--
}

func (s *editState) deleteAt() {
	if s.pos >= len(s.buf) {
		return
	}
	s.size -= utf8.RuneLen(s.buf[s.pos])
	s.buf = append(s.buf[:s.pos], s.buf[s.pos+1:]...)
}

func (s *editState) left() {
	if s.pos > 0 {
		s.pos--
	}
}

func (s *editState) right() {
	if s.pos < len(s.buf) {
		s.pos++
	}
}

// killWord deletes the spaces and then the word before the cursor.
func (s *editState) killWord() {
	i := s.pos
	for i > 0 && s.buf[i-1] == ' ' {
		i--
	}
	for i > 0 && s.buf[i-1] != ' ' {
		i--
	}
	rest := append(append([]rune(nil), s.buf[:i]...), s.buf[s.pos:]...)
	s.setBuf(rest, i)
}

func (s *editState) older() {
	h := s.e.History
	if h == nil || s.hist == 0 {
		return
	}
	if s.hist == len(h.items) {
		s.draft, s.draftOverflow = string(s.buf), s.overflow
	}
	s.hist--
	r := []rune(h.items[s.hist])
	s.setBuf(r, len(r))
	s.overflow = false // the line was replaced
}

func (s *editState) newer() {
	h := s.e.History
	if h == nil || s.hist >= len(h.items) {
		return
	}
	s.hist++
	t := s.draft
	if s.hist < len(h.items) {
		t = h.items[s.hist]
	}
	r := []rune(t)
	s.setBuf(r, len(r))
	s.overflow = s.hist == len(h.items) && s.draftOverflow // a line from the history is whole; the draft is what it was
}

// escape reads the rest of an escape sequence. The arrows, Home, End, Delete and the start of a paste are acted on; a string sequence
// (operating-system command, device control, privacy message, application command) is read to its end and dropped; anything else drops the
// escape and lets the next key be what it is. A sequence that breaks off (a byte that cannot be part of it) ends there and the byte is read as a
// key, so that Enter is not swallowed by a sequence that broke off (a string sequence, which a person does not type, is read to its end or its cap).
func (s *editState) escape() error {
	c, _, err := s.readRune()
	if err != nil {
		return err
	}
	switch c {
	case '[':
		return s.csi()
	case 'O':
		b, _, err := s.readRune()
		if err != nil {
			return err
		}
		switch {
		case strings.ContainsRune("ABCDHF", b):
			s.final("", b)
		case b < 0x40 || b > 0x7e: // not part of a sequence: a key of its own (Enter is never swallowed)
			s.unread()
		}
	case ']', 'P', 'X', '^', '_':
		return s.skipString()
	default:
		s.unread() // c is a key of its own
	}
	return nil
}

func (s *editState) csi() error {
	var params []rune
	for {
		b, _, err := s.readRune()
		if err != nil {
			return err
		}
		switch {
		case b >= 0x30 && b <= 0x3f: // parameter bytes
			if len(params) < 16 {
				params = append(params, b)
			}
		case b >= 0x20 && b <= 0x2f: // intermediate bytes
		case b >= 0x40 && b <= 0x7e: // the final byte
			s.final(string(params), b)
			return nil
		default:
			s.unread()
			return nil
		}
	}
}

// skipString reads and drops a string sequence up to its terminator (BEL, or ESC and a backslash), at most maxEscString characters.
func (s *editState) skipString() error {
	for n := 0; n < maxEscString; n++ {
		b, _, err := s.readRune()
		if err != nil {
			return err
		}
		switch b {
		case 0x07:
			return nil
		case 0x1b:
			nb, _, err := s.readRune()
			if err != nil {
				return err
			}
			if nb != '\\' {
				s.unread()
			}
			return nil
		}
	}
	return nil
}

func (s *editState) final(params string, final rune) {
	switch final {
	case 'A':
		s.older()
	case 'B':
		s.newer()
	case 'C':
		s.right()
	case 'D':
		s.left()
	case 'H':
		s.pos = 0
	case 'F':
		s.pos = len(s.buf)
	case '~':
		switch params {
		case "1", "7":
			s.pos = 0
		case "4", "8":
			s.pos = len(s.buf)
		case "3":
			s.deleteAt()
		case "200":
			s.inPaste = true
			s.suspect = true
		case "201":
			s.hostile("a paste held control codes and was dropped") // no terminal sends the end of a paste where none was open
		}
	}
}

// complete handles Tab: one candidate is put in (with a space after it unless the line goes on with a dot, a bracket or an equals sign), several
// are extended to what they share, and when there is nothing to add they are listed.
func (s *editState) complete() {
	if s.e.Complete == nil {
		return
	}
	start, cands := s.e.Complete(string(s.buf[:s.pos]))
	clean := cleanCandidates(cands)
	if len(clean) == 0 || start < 0 || start > s.pos {
		s.write("\a")
		return
	}
	typed := string(s.buf[start:s.pos])
	replace := func(with string) {
		r := append(append([]rune(nil), s.buf[:start]...), []rune(with)...)
		at := len(r)
		r = append(r, s.buf[s.pos:]...)
		if len(string(r)) > maxLine {
			s.write("\a") // it does not fit: the line stays as it is
			return
		}
		s.setBuf(r, at)
	}
	if len(clean) == 1 {
		c := clean[0]
		if !strings.ContainsAny(c[len(c)-1:], ".[=(,") {
			c += " "
		}
		replace(c)
		return
	}
	if lcp := commonPrefix(clean); utf8.RuneCountInString(lcp) > utf8.RuneCountInString(typed) {
		replace(lcp)
		return
	}
	s.list(clean)
}

// cleanCandidates drops what may not be offered (an empty text, or one with a character that cannot be typed: it comes from a place that may
// not be ours), and sorts and removes repeats.
func cleanCandidates(c []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range c {
		if x == "" || seen[x] || !utf8.ValidString(x) {
			continue
		}
		ok := true
		for _, r := range x {
			if !typable(r) {
				ok = false
				break
			}
		}
		if ok {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// commonPrefix is the longest start the texts share, a whole number of characters.
func commonPrefix(c []string) string {
	p := []rune(c[0])
	for _, x := range c[1:] {
		r := []rune(x)
		n := 0
		for n < len(p) && n < len(r) && p[n] == r[n] {
			n++
		}
		p = p[:n]
	}
	return string(p)
}

// list shows the candidates in columns below the line, which is then drawn again; more than maxListed are cut, and the cut is said.
func (s *editState) list(c []string) {
	more := 0
	if len(c) > maxListed {
		more = len(c) - maxListed
		c = c[:maxListed]
	}
	w := 0
	for _, x := range c {
		if n := utf8.RuneCountInString(x); n > w {
			w = n
		}
	}
	w += 2
	per := s.width / w
	if per < 1 {
		per = 1
	}
	s.write("\r\n")
	for i, x := range c {
		pad := w - utf8.RuneCountInString(x)
		if (i+1)%per == 0 || i == len(c)-1 {
			s.write(x + "\r\n")
		} else {
			s.write(x + strings.Repeat(" ", pad))
		}
	}
	if more > 0 {
		s.write(fmt.Sprintf("... and %d more\r\n", more))
	}
}

// redraw writes the prompt and the visible part of the line over what is on the screen and puts the cursor where it belongs. A line that does
// not fit is shown as a window that always holds the cursor, narrower than the terminal so that nothing wraps, with a < in front when text is
// hidden on the left and a > behind when it is hidden on the right.
func (s *editState) redraw() {
	avail := s.width - len(s.prompt) - 1
	if avail < 1 {
		avail = 1
	}
	var b strings.Builder
	b.WriteString("\r")
	b.WriteString(string(s.prompt))
	col := len(s.prompt) + s.pos
	if len(s.buf) <= avail {
		b.WriteString(string(s.buf))
	} else {
		inner := avail - 2 // a column for each mark
		if inner < 1 {
			inner = 1
		}
		start := 0
		if s.pos >= inner {
			start = s.pos - inner + 1
		}
		if start+inner > len(s.buf) {
			start = len(s.buf) - inner
		}
		end := start + inner
		left, right := " ", " "
		if start > 0 {
			left = "<"
		}
		if end < len(s.buf) {
			right = ">"
		}
		b.WriteString(left)
		b.WriteString(string(s.buf[start:end]))
		b.WriteString(right)
		col = len(s.prompt) + 1 + s.pos - start
	}
	b.WriteString("\x1b[K\r")
	if col > 0 {
		fmt.Fprintf(&b, "\x1b[%dC", col)
	}
	s.write(b.String())
}
