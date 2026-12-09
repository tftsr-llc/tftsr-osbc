// SPDX-License-Identifier: AGPL-3.0-only

package logfwd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

const (
	// DefaultJournalctl is the program that reads the journal, by absolute path: nothing is found through PATH.
	DefaultJournalctl = "/usr/bin/journalctl"
	// DefaultBackoff is the first delay before a failed batch is sent again; it doubles up to MaxBackoff.
	DefaultBackoff = time.Second
	MaxBackoff     = 60 * time.Second
	// maxBatchBytes bounds a batch by size as batch_size does by count (with messages cut at 64 KiB, 2000 entries could be 128 MiB).
	maxBatchBytes = 1 << 20
	maxStderr     = 4096
	startTimeout  = 30 * time.Second
)

// Sender takes the OTLP/JSON request of a batch of log records. *alarm.OTLP is one.
type Sender interface {
	SendLogs(ctx context.Context, body []byte) error
}

// Options are what the program sets and the tests change.
type Options struct {
	Journalctl string // default DefaultJournalctl
	StateDir   string // the saved position and the status
	Hostname   string // the host.name of the resource; default os.Hostname
	Version    string // service.version of the resource
	MinBackoff time.Duration
	MaxBackoff time.Duration
	Logf       func(format string, args ...any) // never given a message of the journal, a token or a path of the configuration
}

func (o *Options) defaults() {
	if o.Journalctl == "" {
		o.Journalctl = DefaultJournalctl
	}
	if o.Hostname == "" {
		o.Hostname, _ = os.Hostname()
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = DefaultBackoff
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = MaxBackoff
	}
	if o.Logf == nil {
		o.Logf = log.Printf
	}
}

// Run ships the journal until ctx ends (it then returns nil) or something that cannot be put right by trying again (a saved position that is not a cursor)
// is found.
func Run(ctx context.Context, cfg Config, opt Options) error {
	o, err := alarm.NewOTLP(alarm.OTLPConfig{URL: cfg.URL, ServerName: cfg.ServerName, CAFile: cfg.CAFile, CertFile: cfg.CertFile, KeyFile: cfg.KeyFile,
		BearerFile: cfg.BearerFile, Hostname: opt.Hostname, Version: opt.Version})
	if err != nil {
		return err
	}
	return run(ctx, cfg, opt, o)
}

// nextBackoff doubles a delay up to the cap.
func nextBackoff(d, max time.Duration) time.Duration {
	if d *= 2; d > max {
		return max
	}
	return d
}

type worker struct {
	cfg    Config
	opt    Options
	snd    Sender
	st     store
	cursor string
	stat   status
}

func run(ctx context.Context, cfg Config, opt Options, snd Sender) error {
	opt.defaults()
	w := &worker{cfg: cfg, opt: opt, snd: snd, st: store{dir: opt.StateDir}}
	c, err := w.st.load()
	if err != nil {
		return err
	}
	w.cursor = c
	if w.cursor == "" && !cfg.FromStart {
		// "from now on" is a place in the journal, saved at once: a journalctl that is started again must not skip what came in between
		if c, err := w.startPoint(ctx); err != nil {
			opt.Logf("osbc-logfwd: the end of the journal could not be found (%v); starting from the next entry", err)
		} else if c != "" {
			w.cursor = c
			if err := w.st.save(c); err != nil {
				opt.Logf("osbc-logfwd: the position could not be saved: %v", err)
			}
		}
	}
	delay := opt.MinBackoff
	for ctx.Err() == nil {
		before := w.stat.Shipped + w.stat.Dropped
		err := w.stream(ctx)
		if ctx.Err() != nil {
			break
		}
		if w.stat.Shipped+w.stat.Dropped > before {
			delay = opt.MinBackoff
		} else {
			delay = nextBackoff(delay, opt.MaxBackoff)
		}
		opt.Logf("osbc-logfwd: journalctl ended (%v); starting it again in %v", err, delay)
		w.noteError(fmt.Errorf("journalctl ended: %w", err))
		sleep(ctx, delay)
	}
	return nil //nolint:nilerr // a stop is the normal end: the error of the last journalctl is of no interest
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// startPoint is the cursor of the newest entry of the journal ("" when it is empty).
func (w *worker) startPoint(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.opt.Journalctl, "--output=json", "--no-pager", "--all", "--system", "--lines=1") //nolint:gosec // a fixed program, fixed arguments
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var out bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, n: MaxLine}
	if err := cmd.Run(); err != nil {
		return "", err
	}
	line := bytes.TrimSpace(out.Bytes())
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	if len(line) == 0 {
		return "", nil
	}
	e, err := parseEntry(line)
	if err != nil {
		return "", err
	}
	return e.Cursor, nil
}

// args are the arguments of journalctl: all values come from the validated configuration or the saved cursor, each its own argument.
func (w *worker) args() []string {
	a := []string{"--output=json", "--follow", "--no-pager", "--all", "--priority=" + strconv.Itoa(w.cfg.MinPriority)}
	for _, u := range w.cfg.Units {
		a = append(a, "--unit="+u)
	}
	switch {
	case w.cursor != "":
		a = append(a, "--lines=all", "--after-cursor="+w.cursor)
	case w.cfg.FromStart:
		a = append(a, "--lines=all")
	default:
		a = append(a, "--lines=0") // an empty journal: what comes in is new
	}
	return a
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		_, _ = l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

type lineMsg struct {
	line    []byte
	tooLong bool
}

// readLine reads one line of at most max bytes; a longer one is read to its end and dropped (tooLong), so that memory does not grow with the input. A last
// line without a newline is a line.
func readLine(r *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	for {
		part, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(line) > 0 && errors.Is(err, io.EOF) {
				return line, tooLong, nil
			}
			return nil, false, err
		}
		if !tooLong {
			if len(line)+len(part) > max {
				tooLong, line = true, line[:0]
			} else {
				line = append(line, part...)
			}
		}
		if !isPrefix {
			return line, tooLong, nil
		}
	}
}

// stream runs journalctl and ships what it prints until it ends or ctx does. The pipe is the queue: while a batch cannot be delivered nothing is read, and
// journalctl waits.
func (w *worker) stream(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, w.opt.Journalctl, w.args()...) //nolint:gosec // a fixed program; arguments from the validated configuration, never a shell
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var errBuf bytes.Buffer
	cmd.Stderr = &limitWriter{w: &errBuf, n: maxStderr}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	lines := make(chan lineMsg)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(lines)
		r := bufio.NewReaderSize(out, 64<<10)
		for {
			l, tooLong, err := readLine(r, MaxLine)
			if err != nil {
				return
			}
			select {
			case lines <- lineMsg{line: l, tooLong: tooLong}:
			case <-done:
				return
			}
		}
	}()
	shipErr := w.pump(ctx, lines)
	close(done)
	if ctx.Err() != nil || shipErr != nil {
		_ = out.Close()
	}
	wg.Wait()
	werr := cmd.Wait()
	if shipErr != nil {
		return shipErr
	}
	if werr != nil {
		return fmt.Errorf("%w: %s", werr, bytes.TrimSpace(errBuf.Bytes()))
	}
	return errors.New("it exited")
}

// pump batches the lines and ships a batch when it has batch_size entries (or maxBatchBytes), or batch_seconds after its first entry.
func (w *worker) pump(ctx context.Context, lines <-chan lineMsg) error {
	var batch []entry
	var size int
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var tick <-chan time.Time
	flush := func() error {
		if tick != nil {
			timer.Stop()
			tick = nil
		}
		b := batch
		batch, size = nil, 0
		if len(b) == 0 {
			return nil
		}
		return w.ship(ctx, b)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick:
			tick = nil
			if err := flush(); err != nil {
				return err
			}
		case m, ok := <-lines:
			if !ok {
				return flush()
			}
			if m.tooLong {
				w.stat.Dropped++
				w.opt.Logf("osbc-logfwd: an entry of more than %d bytes was not shipped", MaxLine)
				continue
			}
			e, err := parseEntry(m.line)
			if err != nil {
				w.opt.Logf("osbc-logfwd: a line of journalctl was skipped (%v)", err)
				continue
			}
			batch, size = append(batch, e), size+e.Size
			if len(batch) == 1 {
				timer.Reset(time.Duration(w.cfg.BatchSeconds) * time.Second)
				tick = timer.C
			}
			if len(batch) >= w.cfg.BatchSize || size >= maxBatchBytes {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
}

// ship delivers a batch, trying again with a growing delay until the collector answers 2xx. The collector refusing the request itself (400, 413, 422) is
// no reason to wait: a batch is cut in two and the halves sent, an entry alone is dropped and counted. It returns an error only when ctx ends.
func (w *worker) ship(ctx context.Context, es []entry) error {
	delay := w.opt.MinBackoff
	for {
		body, err := buildRequest(w.opt.Hostname, w.opt.Version, es, time.Now())
		if err == nil {
			err = w.snd.SendLogs(ctx, body)
		}
		if err == nil {
			w.delivered(es, false)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var rej *alarm.Rejected
		if errors.As(err, &rej) {
			if len(es) > 1 {
				mid := len(es) / 2
				if err := w.ship(ctx, es[:mid]); err != nil {
					return err
				}
				return w.ship(ctx, es[mid:])
			}
			w.opt.Logf("osbc-logfwd: the collector refused an entry (%v); it is dropped", err)
			w.noteError(err)
			w.delivered(es, true)
			return nil
		}
		w.opt.Logf("osbc-logfwd: %d entries not delivered (%v); trying again in %v", len(es), err, delay)
		w.noteError(err)
		sleep(ctx, delay)
		delay = nextBackoff(delay, w.opt.MaxBackoff)
	}
}

// delivered moves the saved position past the batch: the collector has it (or, dropped, will never take it).
func (w *worker) delivered(es []entry, dropped bool) {
	w.cursor = es[len(es)-1].Cursor
	if dropped {
		w.stat.Dropped += uint64(len(es))
	} else {
		w.stat.Shipped += uint64(len(es))
		w.stat.LastSuccess = time.Now().UTC()
	}
	if err := w.st.save(w.cursor); err != nil {
		w.opt.Logf("osbc-logfwd: the position could not be saved: %v", err)
	}
	w.writeStatus()
}

func (w *worker) noteError(err error) {
	w.stat.LastError, w.stat.LastErrorTime = err.Error(), time.Now().UTC()
	w.writeStatus()
}

func (w *worker) writeStatus() {
	w.stat.Time = time.Now().UTC()
	if err := w.st.writeStatus(w.stat); err != nil {
		w.opt.Logf("osbc-logfwd: the status could not be written: %v", err)
	}
}
