// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"os"
	"strings"
	"time"
)

// Quiet finds what comes behind an answer at a terminal: the rest of a text that was pasted, which may look like commands. It cannot find what comes later than it looks, so the
// first line behind a question is not trusted either (Editor.Distrust).
type Quiet struct {
	// In is the one reader of the terminal.
	In *bufio.Reader
	// Raw makes the terminal give every byte and not only whole lines, and gives what puts it back (TakeTerminal). nil: it gives every byte already (a pipe, in a test).
	Raw func() (restore func(), err error)
	// Flush throws away what the terminal has received; Pending says how much that is, below zero when that is not known. nil: nothing is there.
	Flush   func()
	Pending func() int
}

// How long nothing may come: Calm behind a text, a sentence or a password, and AnswerCalm behind a short answer, whose person waits for what they asked for. LongPaste is when what
// does not end has to be given up.
const (
	Calm       = time.Second
	AnswerCalm = 300 * time.Millisecond
	LongPaste  = time.Minute
)

func (q *Quiet) waiting() int {
	if q.Pending == nil {
		return 0
	}
	return q.Pending()
}

// Drop throws away what is there, and says whether there was, or may have been, anything.
func (q *Quiet) Drop() (some bool) {
	if n := q.In.Buffered(); n > 0 {
		some = true
		_, _ = q.In.Discard(n)
	}
	if q.waiting() != 0 { // below zero too: nobody knows
		some = true
	}
	if q.Flush != nil { // always: a line without its end is thrown away too, and is not in the number
		q.Flush()
	}
	return some
}

// Settle waits until nothing has come for the time first, throws away what does come, and says whether there was anything. When something came the rest of it is waited for longer:
// until nothing has come for calm. A few line ends are no text: some terminals send two bytes for Enter, and some people press it twice. A terminal that cannot be watched counts as one from which something came. endless says that it went on for longer than long.
//
// The time is the one in which this process looked, and not the one of the clock: a machine that is paused looks again when it goes on, for the whole time.
func (q *Quiet) Settle(first, calm, long time.Duration) (some, endless bool) {
	every := true // every byte is seen, not only a line with its end
	if q.Raw != nil {
		if back, err := q.Raw(); err == nil {
			defer back()
		} else {
			every, some = false, true
		}
	}
	if some {
		first = calm
	}
	step := max(min(first, calm)/50, time.Millisecond)
	var quiet, watched time.Duration
	left := maxLineEnds
	for last := time.Now(); ; time.Sleep(step) {
		now := time.Now() // before the look: what comes while this process stands still is found by the next one
		d := min(now.Sub(last), 2*step)
		last = now
		quiet, watched = quiet+d, watched+d
		n := q.waiting()
		ends := 0
		if every {
			ends = q.lineEnds(n, left)
		}
		switch {
		case ends > 0: // and what comes behind them is looked for anew
			left, quiet = left-ends, 0
		case every && q.In.Buffered() == 0 && n == 0:
			// Nothing is there, and nothing is thrown away: what comes from now on is for the next look. Thrown away here, nobody would know of it.
		case n < 0 && q.In.Buffered() == 0: // something may be there, every time: that must not go on for ever
			q.Drop()
			some, first = true, calm
		case q.Drop():
			some, first, quiet = true, calm, 0
		}
		if quiet >= first {
			return some, false
		}
		if watched > long {
			return some, true
		}
	}
}

// WatchTerminal finds what comes behind an answer at the terminal f, which in reads.
func WatchTerminal(f *os.File, in *bufio.Reader) *Quiet {
	return &Quiet{In: in, Raw: func() (func(), error) { return TakeTerminal(func() (func(), error) { return RawMode(f) }) },
		Flush: func() { FlushInput(f) }, Pending: func() int { return PendingInput(f) }}
}

// Early waits for a line, at most for d, and says whether it came. It is asked right behind a question: a line that comes sooner than a person answers may not be an answer. The time
// is the one in which this process looked, as in Settle. When nobody knows what the terminal has received the clock must do.
func (q *Quiet) Early(d time.Duration) bool {
	step := max(d/50, time.Millisecond)
	var watched time.Duration
	for last := time.Now(); watched < d; time.Sleep(step) {
		now := time.Now()
		watched += min(now.Sub(last), 2*step)
		last = now
		if q.In.Buffered() > 0 {
			return true
		}
		if n := q.waiting(); n < 0 {
			_, err := q.In.Peek(1)
			return err == nil && time.Since(now) < d-watched
		} else if n > 0 {
			return true
		}
	}
	return false
}

// ReadAnswer reads the line that answers a question.
//
// Some terminals send CR LF or CR NUL for Enter. The second byte of the one that ended the line before can come after the question: an empty line right behind the question, sooner
// than a person answers, is no answer, and a NUL at the start is not a part of one.
func ReadAnswer(r *bufio.Reader) (string, error) {
	for start := time.Now(); ; {
		l, err := ReadLine(r)
		l = strings.TrimLeft(l, "\x00")
		if err != nil || l != "" || time.Since(start) >= quietGap {
			return l, err
		}
	}
}

// maxLineEnds is how many bytes of line ends behind an answer are still an Enter: two of them, each with two bytes.
const maxLineEnds = 4

// lineEnds takes what is there when it is nothing but line ends, at most the number left, and says how many it took.
func (q *Quiet) lineEnds(waiting, left int) int {
	n := waiting + q.In.Buffered()
	if waiting < 0 || n == 0 || n > left {
		return 0
	}
	b, err := q.In.Peek(n)
	if err != nil || strings.Trim(string(b), "\r\n\x00") != "" {
		return 0
	}
	n, _ = q.In.Discard(n)
	return n
}
