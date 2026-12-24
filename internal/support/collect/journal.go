// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"bytes"
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// The journal is asked for from its end (journalctl --reverse), and is read until a limit is met: what is left out is then the oldest and never the newest, whether the
// limit is the lines, the bytes, the time, the disk or the bundle. (--since with --lines gives the OLDEST lines.) What was read is turned round in pieces, each without
// its secrets and compressed in memory: nothing of it is on the disk before it is in the bundle.
const (
	journalLines = 200000 // of a file
	journalPiece = 4 << 20
	journalEntry = 1 << 20 // of one entry, which can have many lines
	// tailTime is kept of the time of the bundle for its end.
	tailTime = 20 * time.Second
	maxNames = 1000
	// journalGap is how long a journal can be without a line for no reason.
	journalGap = 10 * time.Minute
)

type source struct {
	name string
	max  int64
	// share says that several programs write into it: one of them may use half of it at most, so that a flood of one leaves the lines of the others.
	share bool
	what  []string
}

// The media relay is the last one: it writes the most, and what it wrote must not take the time of the others. The lines of logins and of sudo are found by their
// facility (auth, authpriv): a unit for each session (session-*) makes a query of thousands of terms.
var sources = []source{
	{"osbc.txt", 64 << 20, true, []string{"--unit=osbc-*"}},
	{"kamailio.txt", 80 << 20, false, []string{"--unit=kamailio*"}},
	{"kernel.txt", 16 << 20, false, []string{"_TRANSPORT=kernel"}},
	{"system.txt", 40 << 20, true, []string{"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "+", "SYSLOG_IDENTIFIER=systemd", "+", "_SYSTEMD_UNIT=init.scope", "_SYSTEMD_UNIT=NetworkManager.service", "_SYSTEMD_UNIT=NetworkManager-dispatcher.service",
		"_SYSTEMD_UNIT=chronyd.service", "_SYSTEMD_UNIT=sshd.service", "_SYSTEMD_UNIT=valkey.service", "_SYSTEMD_UNIT=nftables.service", "_SYSTEMD_UNIT=systemd-logind.service", "_SYSTEMD_UNIT=systemd-journald.service",
		"_SYSTEMD_UNIT=systemd-udevd.service", "_SYSTEMD_UNIT=systemd-modules-load.service", "_SYSTEMD_UNIT=systemd-fsck-root.service", "_SYSTEMD_UNIT=systemd-boot-update.service", "_SYSTEMD_UNIT=dbus-broker.service"}},
	{"rtpengine.txt", 48 << 20, false, []string{"--unit=rtpengine*"}},
}

func (r *run) journal() {
	at := func(t time.Time) string { return "@" + strconv.FormatInt(t.Unix(), 10) }
	base := []string{"--utc", "--no-pager", "--quiet", "--output=short-iso-precise", "--since=" + at(r.req.From), "--until=" + at(r.req.To.Add(time.Second))}
	if t, err := time.Parse(stamp, r.first(20*time.Second, base)); err == nil && t.Sub(r.req.From) > journalGap {
		r.note("the journal of this SBC goes back to %s only, and the time that was asked for begins at %s", t.UTC().Format(time.RFC3339), r.req.From.UTC().Format(time.RFC3339))
	}
	for i, s := range sources {
		if r.stopped() {
			r.note("%s: left out: %s", s.name, r.over)
			continue
		}
		limit := commandLimit
		if end, ok := r.ctx.Deadline(); ok { // each of the files that are left has the same part of the time
			limit = min(limit, max((time.Until(end)-tailTime)/time.Duration(len(sources)-i), time.Second))
		}
		r.newestOf(s, limit, append(slices.Clone(base), s.what...))
	}
}

// first is when the first line of a query was written, as the journal gives it ("" when it cannot be told). (--since with --lines=1 gives the first line.)
func (r *run) first(limit time.Duration, args []string) string {
	ctx, cancel := context.WithTimeout(r.ctx, limit)
	defer cancel()
	var b bytes.Buffer
	err := r.Run(ctx, &b, "journalctl", append(slices.Clone(args), "--lines=1")...)
	if s := (*Said)(nil); err != nil && (!errors.As(err, &s) || s.Err != nil) {
		return ""
	}
	return stampOf(b.Bytes())
}

func (r *run) newestOf(s source, limit time.Duration, args []string) {
	n := &newest{r: r, s: s, max: min(s.max, r.left), cur: &piece{}, names: map[string]*writer{}}
	first := r.first(min(limit, 20*time.Second), args)
	ctx, cancel := context.WithTimeout(r.ctx, limit)
	err := r.Run(ctx, n, "journalctl", append(slices.Clone(args), "--reverse")...)
	over := ctx.Err()
	cancel()
	damaged := ""
	if s := (*Said)(nil); errors.As(err, &s) && (s.Err == nil || n.why != "") {
		damaged, err = s.Text, s.Err
	}
	switch {
	case n.why != "":
	case r.stopped():
		n.why = r.over
	case over != nil:
		n.why = "the time for it was over"
	case err != nil: // also when the journal deletes its oldest files while they are read
		n.lost = err.Error()
	}
	n.end(err == nil && n.why == "")
	defer func() { r.held = 0 }()
	w, err := r.archive.Create(r.cur.ID + "/" + s.name)
	if err == nil {
		err = n.give(w)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		r.cur.Files++
	}
	if err != nil {
		r.note("%s: not whole: %v", s.name, err)
	}
	r.cur.Removed += n.cut
	if n.why == "" && n.lost == "" && later(n.at, first) {
		n.lost = "the journal gave no more: its oldest files were deleted while it was read"
	}
	if damaged != "" && damaged != r.damaged { // most often it is the same for each of the files
		r.damaged = damaged
		r.note("%s and the files after it: lines can be missing, because a part of the journal cannot be read: %s", s.name, strings.ReplaceAll(damaged, "\n", "; "))
	}
	n.tell()
}

// writer is what one program wrote into a file.
type writer struct {
	lines   int
	bytes   int64
	since   string // of its oldest line that is kept
	dropped int
}

// piece is a part of the journal: the entries as they came, the newest first, and where each begins.
type piece struct {
	b  []byte
	at []int
}

// back gives the entries of a piece to w in the order of the time: all, or the newest that have at least so many lines.
func (p *piece) back(w io.Writer, lines int) error {
	last := len(p.at)
	if lines > 0 {
		for i, n := 0, 0; i < len(p.at) && n < lines; i++ {
			n += bytes.Count(p.entry(i), []byte("\n"))
			last = i + 1
		}
	}
	for i := last - 1; i >= 0; i-- {
		if _, err := w.Write(p.entry(i)); err != nil {
			return err
		}
	}
	return nil
}

func (p *piece) entry(i int) []byte {
	if i+1 < len(p.at) {
		return p.b[p.at[i]:p.at[i+1]]
	}
	return p.b[p.at[i]:]
}

var errEnough = errors.New("enough was read")

// newest reads the journal from its end.
type newest struct {
	r   *run
	s   source
	max int64

	line, entry []byte
	cur, before *piece // the piece that is filled, and the one before it, which is newer
	done        [][]byte
	lines       int
	bytes       int64
	since       string // when the oldest line was written that is kept,
	at          string // and the oldest that came, as the journal gives it
	names       map[string]*writer
	why         string // it takes no more
	lost        string // it got no more
	cutLines    int    // of entries that are too long
	err         error

	cut, long, keyLines int
}

func (n *newest) Write(p []byte) (int, error) {
	size := len(p)
	for len(p) > 0 && n.why == "" {
		i := bytes.IndexByte(p, '\n')
		part := p
		if i >= 0 {
			part = p[:i]
		}
		p = p[len(part):]
		n.line = append(n.line, part[:min(len(part), support.MaxLine+1-len(n.line))]...) // (one byte too many, so that the check for secrets sees that it is too long)
		if i < 0 {
			continue
		}
		p = p[1:]
		if len(n.line) > 0 && n.line[0] != ' ' { // the further lines of an entry are indented
			n.take()
		}
		if len(n.entry)+len(n.line) < journalEntry {
			n.entry = append(append(n.entry, n.line...), '\n')
		} else {
			n.cutLines++
		}
		n.line = n.line[:0]
	}
	if n.why != "" {
		return 0, errEnough
	}
	return size, nil
}

// nameOf is who wrote an entry (TIME HOST NAME[PID]: TEXT), and timeOf when.
func nameOf(e []byte) string {
	f := bytes.SplitN(e[:min(len(e), 300)], []byte(" "), 4)
	if len(f) < 4 {
		return ""
	}
	name, _, _ := bytes.Cut(bytes.TrimSuffix(f[2], []byte(":")), []byte("["))
	return string(name)
}

const stamp = "2006-01-02T15:04:05.999999-0700"

func stampOf(e []byte) string {
	t, _, _ := bytes.Cut(e[:min(len(e), 40)], []byte(" "))
	if _, err := time.Parse(stamp, string(t)); err != nil {
		return ""
	}
	return string(t)
}

// later says that the oldest line that came is younger than the first one the journal had: lines are missing. (A first one that is not known says nothing.)
func later(came, first string) bool {
	f, err := time.Parse(stamp, first)
	if err != nil {
		return false
	}
	c, err := time.Parse(stamp, came)
	return err != nil || c.After(f)
}

func timeOf(e []byte) string {
	at, err := time.Parse(stamp, stampOf(e))
	if err != nil {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

// take takes the entry that is complete.
func (n *newest) take() {
	e := n.entry
	if len(e) == 0 || n.why != "" {
		return
	}
	n.entry = n.entry[:0]
	if t := stampOf(e); t != "" {
		n.at = t
	}
	lines, size := bytes.Count(e, []byte("\n")), int64(len(e))
	name := ""
	if n.s.share {
		if name = nameOf(e); n.names[name] == nil && len(n.names) >= maxNames {
			name = ""
		}
	}
	u := n.names[name]
	if u == nil {
		u = &writer{}
		n.names[name] = u
	}
	if n.s.share && (u.dropped > 0 || u.lines+lines > journalLines/2 || u.bytes+size > n.max/2) {
		u.dropped += lines
		if !bytes.Contains(e, []byte("PRIVATE KEY")) { // (the beginning of a key says that what comes after it is its text)
			return
		}
	}
	switch {
	case n.lines+lines > journalLines:
		n.why = fmt.Sprintf("there are more than %d lines in that time", journalLines)
	case n.bytes+size > n.max:
		n.why = errFull.Error()
	case n.r.stopped():
		n.why = n.r.over
	}
	if n.why != "" {
		return
	}
	n.lines, n.bytes, u.lines, u.bytes = n.lines+lines, n.bytes+size, u.lines+lines, u.bytes+size
	if t := timeOf(e); t != "" {
		n.since = t
		if u.dropped == 0 {
			u.since = t
		}
	}
	n.cur.at, n.cur.b = append(n.cur.at, len(n.cur.b)), append(n.cur.b, e...)
	if len(n.cur.b) >= journalPiece {
		n.keep(n.before, n.cur)
		n.before, n.cur = n.cur, &piece{}
	}
}

// end takes what is left. What a program that was ended had begun to write is not whole.
func (n *newest) end(whole bool) {
	if whole && len(n.line) > 0 {
		_, _ = n.Write([]byte("\n"))
	}
	n.take()
	n.keep(n.before, n.cur)
	n.keep(n.cur, nil)
	n.before, n.cur = nil, nil
}

// keep makes a piece ready: in the order of the time, without secrets, compressed. older is the one before it in time: a private key can begin there. When there is
// none, the first lines can be those of a key whose beginning is left out.
func (n *newest) keep(p, older *piece) {
	if p == nil || len(p.at) == 0 || n.err != nil {
		return
	}
	var out bytes.Buffer
	z, err := flate.NewWriter(&out, flate.BestSpeed)
	if err != nil {
		n.err = err
		return
	}
	to := &turned{w: io.Discard}
	s := support.NewScrubber(to, &n.r.known)
	s.InKey() // also before the older piece: it can be short, or begin in a key itself
	if older != nil {
		_ = older.back(s, support.MaxKeyGap)
		s.Cut, s.Long, s.KeyLines = 0, 0, 0
	}
	to.w = z
	if err = p.back(s, 0); err == nil {
		err = s.Close()
	}
	if cerr := z.Close(); err == nil {
		err = cerr
	}
	n.err = err
	n.cut, n.long, n.keyLines = n.cut+s.Cut, n.long+s.Long, n.keyLines+s.KeyLines
	n.done = append(n.done, slices.Clone(out.Bytes()))
	n.r.held += int64(out.Len())
}

type turned struct{ w io.Writer }

func (t *turned) Write(p []byte) (int, error) { return t.w.Write(p) }

// give writes the pieces, the oldest first. (The limits were kept while they were read.)
func (n *newest) give(w io.Writer) error {
	for i := len(n.done) - 1; i >= 0; i-- {
		size, err := io.Copy(w, flate.NewReader(bytes.NewReader(n.done[i]))) //nolint:gosec // what this program compressed itself, up to the limit of the file
		n.r.left, n.r.cur.Bytes = n.r.left-size, n.r.cur.Bytes+size
		if err != nil {
			return err
		}
		n.done[i] = nil
	}
	return n.err
}

// tell says what is not in the file.
func (n *newest) tell() {
	name := n.s.name
	if n.since == "" {
		n.since = "a time that is not known"
	}
	switch {
	case n.lost != "" && n.lines == 0:
		n.r.note("%s: not whole: %s", name, n.lost)
	case n.lost != "":
		n.r.note("%s: not whole: %s. It begins at %s: older lines are missing", name, n.lost, n.since)
	case n.why != "" && n.lines == 0:
		n.r.note("%s: left out: %s", name, n.why)
	case n.why != "":
		n.r.note("%s: it begins at %s: the older lines are left out (%s). Choose a shorter time", name, n.since, n.why)
	}
	for _, w := range slices.Sorted(maps.Keys(n.names)) {
		if u := n.names[w]; u.dropped > 0 {
			n.r.note("%s: %s wrote more than half of what the file may hold: its lines begin at %s, and %d older ones are left out", name, w, u.since, u.dropped)
		}
	}
	if n.keyLines > 0 {
		n.r.note("%s: the text of %d lines of private keys was cut", name, n.keyLines)
	}
	if n.cutLines > 0 {
		n.r.note("%s: %d lines of entries with more than 1 MB were left out", name, n.cutLines)
	}
	if n.long > 0 {
		n.r.note("%s: %d lines were too long and were cut", name, n.long)
	}
}
