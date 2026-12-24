// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// waiting is a terminal that has received some bytes.
type waiting struct {
	n, looks, flushed int
	look              func(w *waiting)
}

func (w *waiting) quiet() *Quiet {
	return &Quiet{In: bufio.NewReader(strings.NewReader("")), Raw: func() (func(), error) { return func() {}, nil },
		Pending: func() int {
			n := w.n
			if w.looks++; w.look != nil {
				w.look(w)
			}
			return n
		},
		Flush: func() { w.flushed++; w.n = 0 }}
}

func TestWhatComesBehindAnAnswerIsFound(t *testing.T) {
	const calm, long = 50 * time.Millisecond, time.Minute
	w := &waiting{}
	if some, endless := w.quiet().Settle(calm, calm, long); some || endless || w.looks < 5 || w.flushed != 0 {
		t.Errorf("nothing came: %v %v, %+v", some, endless, w)
	}
	w = &waiting{n: 3}
	if some, _ := w.quiet().Settle(calm, calm, long); !some || w.n != 0 {
		t.Error("what was there is not found")
	}
	// a short look becomes a long one when something came
	w = &waiting{n: 3}
	start := time.Now()
	if some, _ := w.quiet().Settle(time.Millisecond, 200*time.Millisecond, long); !some || time.Since(start) < 200*time.Millisecond {
		t.Error("the rest is not waited for")
	}
	// the reader has it already
	w = &waiting{}
	q := w.quiet()
	q.In = bufio.NewReader(strings.NewReader("poweroff\n"))
	if _, err := q.In.Peek(1); err != nil {
		t.Fatal(err)
	}
	if some, _ := q.Settle(calm, calm, long); !some || q.In.Buffered() != 0 {
		t.Error("what the reader holds is not found")
	}
	w = &waiting{look: func(w *waiting) { w.n = 1 }}
	if some, endless := w.quiet().Settle(calm, calm, 100*time.Millisecond); !some || !endless {
		t.Error("it goes on for ever")
	}
}

// A machine that is paused has not looked meanwhile. sshd was paused too: what it holds comes a moment after the next look.
func TestATimeInWhichNobodyLookedDoesNotCount(t *testing.T) {
	const calm = 500 * time.Millisecond
	var paused time.Time
	w := &waiting{}
	w.look = func(w *waiting) {
		switch {
		case w.looks == 3:
			time.Sleep(2 * calm)
			paused = time.Now()
		case !paused.IsZero() && w.flushed == 0 && time.Since(paused) > 50*time.Millisecond:
			w.n = 17
		}
	}
	if some, _ := w.quiet().Settle(calm, calm, time.Minute); !some {
		t.Errorf("what came after the pause is not found, %d looks", w.looks)
	}
	// and a long pause is no paste without an end
	w = &waiting{look: func(w *waiting) {
		if w.looks == 3 {
			time.Sleep(2 * calm)
		}
	}}
	if some, endless := w.quiet().Settle(calm/10, calm/10, calm); some || endless {
		t.Error("the pause counts as a paste")
	}
}

func TestATerminalThatCannotBeWatchedIsNotQuiet(t *testing.T) {
	const calm, long = 50 * time.Millisecond, time.Minute
	w := &waiting{}
	q := w.quiet()
	q.Raw = func() (func(), error) { return nil, errors.New("no") }
	if some, endless := q.Settle(calm, calm, long); !some || endless || w.flushed == 0 {
		t.Error("half a line would not be seen, and that is not said")
	}
	w = &waiting{n: -1}
	q = w.quiet()
	q.Flush = func() { w.flushed++ } // and still nobody knows
	if some, endless := q.Settle(calm, calm, long); !some || endless || w.flushed == 0 {
		t.Errorf("a number that is not known is none: %v %v", some, endless)
	}
	w.flushed = 0
	if !q.Drop() || w.flushed != 1 {
		t.Error("a number that is not known is none")
	}
}

const poweroff = "poweroff confirm\r"

// The line behind a question or a pasted text is not run by the Enter that comes with it.
func TestTheLineBehindAQuestionWaitsForThePerson(t *testing.T) {
	h, err := LoadHistory("", 10)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	var out bytes.Buffer
	e := &Editor{calm: true, Distrust: true, Out: &out, History: h, now: clk.now,
		// two empty lines, the rest of the paste, another piece of it, and then the person
		In: bufio.NewReader(&steppedReader{r: &chunkReader{chunks: []string{"\r", "\r", poweroff, "restart\r", "\x03", "show status", "\r", poweroff}}, clk: clk, step: time.Second})}
	for i, want := range []string{"", "", "show status"} {
		if l, err := e.ReadLine("osbc> "); l != want || err != nil {
			t.Fatalf("%d: %q %v", i, l, err)
		}
	}
	if n := strings.Count(out.String(), restOfAPaste); n != 1 {
		t.Errorf("the person is told %d times", n)
	}
	if strings.Contains(strings.Join(h.Items(), "|"), "poweroff") {
		t.Error("a line that did not run is remembered")
	}
	// it is over: a line that is pasted at the prompt with its end runs, as before
	if l, err := e.ReadLine("osbc> "); l != "poweroff confirm" || err != nil {
		t.Errorf("%q %v", l, err)
	}
}

func TestWithoutEditingTheLineBehindAQuestionIsNotRun(t *testing.T) {
	var out bytes.Buffer
	e := &Editor{plain: true, Distrust: true, Out: &out, In: bufio.NewReader(iotest.OneByteReader(strings.NewReader("\npoweroff confirm\nshow status\n")))}
	for _, want := range []string{"", "show status"} {
		if l, err := e.ReadLine("osbc> "); l != want || err != nil {
			t.Errorf("%q %v", l, err)
		}
	}
	if !strings.Contains(out.String(), "not run") || e.Distrust {
		t.Error("the person is not told")
	}
	// all that is there with it is not run either
	e = &Editor{plain: true, Distrust: true, Out: io.Discard, In: bufio.NewReader(&chunkReader{chunks: []string{"poweroff confirm\nrestart confirm\n", "show status\n"}})}
	if l, err := e.ReadLine("osbc> "); l != "show status" || err != nil {
		t.Errorf("%q %v", l, err)
	}
}

func TestAnAnswerThatDoesNotComeAloneIsNone(t *testing.T) {
	for _, came := range []bool{false, true} {
		var out bytes.Buffer
		var first []time.Duration
		e := &Editor{}
		s := &Shell{Out: &out, Err: &out, Interactive: true, Editor: e, In: bufio.NewReader(strings.NewReader("yes\n")),
			Behind:   func(d time.Duration) bool { first = append(first, d); return came },
			Password: func(string) (string, error) { return "S3cretPw", nil }}
		if err := s.confirm("Sure?"); (err != nil) != came || !e.Distrust {
			t.Errorf("came %v: %v", came, err)
		}
		e.Distrust = false
		if pw, err := s.readPasswordTwice("New: "); (err != nil) != came || came && pw != "" || !e.Distrust {
			t.Errorf("came %v: %v", came, err)
		}
		if len(first) != 2 || first[0] != AnswerCalm || first[1] != Calm {
			t.Errorf("%v", first)
		}
		// a script has nobody at a terminal
		s.Interactive = false
		if _, err := s.readPasswordTwice("New: "); err != nil || len(first) != 2 {
			t.Error(err)
		}
	}
}

// Two bytes for one Enter, or Enter twice, is nothing that was pasted. Many of them, and one with a text behind it, are.
func TestALineEndBehindAnAnswerIsNoText(t *testing.T) {
	for in, want := range map[string]bool{"\n": false, "\r\n": false, "\x00": false, "\n\n\r\n": false, "\n\n\n\n\n": true, "\npoweroff\n": true, "\n ": true, "\x03": true} {
		r := strings.NewReader(in)
		left := len(in)
		q := &Quiet{In: bufio.NewReader(readFunc(func(b []byte) (int, error) { n, err := r.Read(b); left -= n; return n, err })),
			Pending: func() int { return left }, Flush: func() { left = 0 }}
		if some, endless := q.Settle(20*time.Millisecond, 20*time.Millisecond, time.Minute); some != want || endless || left != 0 || q.In.Buffered() != 0 {
			t.Errorf("%q: %v, left %d", in, some, left+q.In.Buffered())
		}
	}
	// a few in every look are many in the end
	w := &waiting{}
	q := w.quiet()
	q.In = bufio.NewReader(readFunc(func(b []byte) (int, error) { b[0] = '\n'; w.n = 0; return 1, nil }))
	w.look = func(w *waiting) { w.n = 1 }
	if some, _ := q.Settle(50*time.Millisecond, 50*time.Millisecond, 200*time.Millisecond); !some {
		t.Error("line ends without an end are nothing")
	}
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(b []byte) (int, error) { return f(b) }

// On a slow line the second byte of the Enter before comes after the question.
func TestTheRestOfTheEnterBeforeIsNoAnswer(t *testing.T) {
	for _, in := range []string{"y\n", "\ny\n", "\x00y\n", "\n\ny\n"} {
		if l, err := ReadAnswer(bufio.NewReader(iotest.OneByteReader(strings.NewReader(in)))); l != "y" || err != nil {
			t.Errorf("%q: %q %v", in, l, err)
		}
	}
	r, w := io.Pipe()
	defer func() { _ = r.Close() }()
	go func() { time.Sleep(3 * quietGap); _, _ = io.WriteString(w, "\ny\n") }()
	if l, err := ReadAnswer(bufio.NewReader(r)); l != "" || err != nil {
		t.Errorf("Enter alone is an answer: %q %v", l, err)
	}
}

func TestWithoutEditingANumberThatIsNeverKnownHoldsOneLine(t *testing.T) {
	e := &Editor{plain: true, Distrust: true, Out: io.Discard, Pending: func() int { return -1 }, In: bufio.NewReader(&chunkReader{chunks: []string{"show status\n", "show alarms\n", "exit\n"}})}
	for _, want := range []string{"show alarms", "exit"} {
		if l, err := e.ReadLine("osbc> "); l != want || err != nil {
			t.Errorf("%q %v, want %q", l, err, want)
		}
	}
}

func TestALineRightBehindAQuestionIsEarly(t *testing.T) {
	const d = 200 * time.Millisecond
	w := &waiting{n: 1}
	if !w.quiet().Early(d) || w.flushed != 0 {
		t.Error("the line is there")
	}
	start := time.Now()
	w = &waiting{}
	if w.quiet().Early(d) || time.Since(start) < d {
		t.Error("nothing came")
	}
	w = &waiting{look: func(w *waiting) { // the process stands still, and the line comes meanwhile
		if w.looks == 3 {
			time.Sleep(2 * d)
			w.n = 1
		}
	}}
	if !w.quiet().Early(d) {
		t.Error("the time of a pause counts")
	}
	for wait, want := range map[time.Duration]bool{0: true, 2 * d: false} { // nobody knows what is there: the clock
		w = &waiting{n: -1}
		q := w.quiet()
		q.In = bufio.NewReader(readFunc(func(b []byte) (int, error) { time.Sleep(wait); return copy(b, "\n"), nil }))
		if got := q.Early(d); got != want || q.In.Buffered() != 1 {
			t.Errorf("after %v: %v", wait, got)
		}
	}
}
