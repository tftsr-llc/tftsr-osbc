// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

func writeState(dir string, st support.Status) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return writeStatus(root, st)
}

func journalNotes(st support.Status) string {
	return strings.Join(st.Parts[len(st.Parts)-1].Notes, "\n")
}

func entry(i int, who, text string) string {
	return fmt.Sprintf("%s sbc-1 %s[7]: %s\n", now.Add(-2*time.Hour+time.Duration(i)*time.Millisecond).Format("2006-01-02T15:04:05.000000-0700"), who, text)
}

// long writes a journal from its end, without holding it.
func long(w io.Writer, n int, line func(i int) string) error {
	for i := n - 1; i >= 0; i-- {
		if _, err := io.WriteString(w, line(i)); err != nil {
			return err
		}
	}
	return nil
}

// fileOf is the name of the file a query is for.
func fileOf(args []string) string {
	for _, s := range sources {
		if slices.Contains(args, s.what[0]) {
			return s.name
		}
	}
	return ""
}

func (h *host) journals(give func(ctx context.Context, w io.Writer, file string) error) {
	h.env.Run = func(ctx context.Context, w io.Writer, p string, args ...string) error {
		if p != "journalctl" {
			_, err := io.WriteString(w, p+"\n")
			return err
		}
		if slices.Contains(args, "--lines=1") && !slices.Contains(args, "--reverse") { // the first line
			_, err := io.WriteString(w, h.oldest)
			return err
		}
		if !slices.Contains(args, "--reverse") || slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--lines") || strings.Contains(a, "session-") }) {
			h.t.Errorf("the journal is asked with %v", args)
		}
		return give(ctx, w, fileOf(args))
	}
}

// newestOf is one file of the journal, and what is said of it.
func (h *host) newestOf(s source, limit time.Duration) (text, notes string) {
	h.t.Helper()
	var b buffer
	r := &run{Env: h.env, ctx: context.Background(), archive: support.NewArchive(&b), size: &counter{w: io.Discard}, dir: h.state, left: 1 << 30, cur: &support.PartReport{ID: "journal"}}
	r.readSecrets()
	r.newestOf(s, limit, s.what)
	if err := r.archive.Close(); err != nil {
		h.t.Fatal(err)
	}
	var out buffer
	if _, err := support.ReadArchive(&b, support.DefaultReadLimits(), func(string) (io.WriteCloser, error) { return &out, nil }); err != nil {
		h.t.Fatal(err)
	}
	if r.cur.Bytes != int64(out.Len()) || r.held != 0 {
		h.t.Errorf("%s: %d bytes told, %d there, %d held", s.name, r.cur.Bytes, out.Len(), r.held)
	}
	return out.String(), strings.Join(r.cur.Notes, "\n") + "\n"
}

func TestTheNewestLinesStay(t *testing.T) {
	const all = journalLines + 5000
	fat := strings.Repeat("0123456789 ", 60)
	h := full(t)
	h.journals(func(ctx context.Context, w io.Writer, file string) error {
		switch file {
		case "kamailio.txt": // more lines than a file may have
			return long(w, all, func(i int) string { return entry(i, "kamailio", fmt.Sprintf("line %d", i)) })
		case "kernel.txt": // more bytes
			return long(w, 40000, func(i int) string { return entry(i, "kernel", fmt.Sprintf("line %d %s", i, fat)) })
		case "system.txt": // one that floods, and one that says little and is the older one
			return long(w, 150000, func(i int) string {
				if i%1000 == 0 {
					return entry(i, "sudo", fmt.Sprintf("line %d", i))
				}
				return entry(i, "sshd", fmt.Sprintf("line %d", i))
			})
		case "rtpengine.txt": // it is ended by the time
			_, _ = io.WriteString(w, entry(9, "rtpengine", "line 9")+entry(8, "rtpengine", "line 8")+entry(7, "rtpengine", "li"))
			<-ctx.Done()
			return errors.New("signal: killed")
		}
		return long(w, 3, func(i int) string { return entry(i, "osbc-api", fmt.Sprintf("line %d\n    more of %d", i, i)) })
	})
	got := map[string]string{}
	var notes string
	for _, s := range sources {
		limit := commandLimit
		if s.name == "rtpengine.txt" {
			limit = 100 * time.Millisecond
		}
		text, n := h.newestOf(s, limit)
		got[s.name], notes = text, notes+n
	}
	if want := entry(0, "osbc-api", "line 0\n    more of 0") + entry(1, "osbc-api", "line 1\n    more of 1") + entry(2, "osbc-api", "line 2\n    more of 2"); got["osbc.txt"] != want {
		t.Errorf("%q", got["osbc.txt"])
	}
	k := strings.Split(strings.TrimSpace(got["kamailio.txt"]), "\n")
	if len(k) != journalLines || !strings.HasSuffix(k[0], "line 5000") || !strings.HasSuffix(k[len(k)-1], fmt.Sprintf("line %d", all-1)) || !slices.IsSorted(k) {
		t.Errorf("%d lines, %q to %q", len(k), k[0], k[len(k)-1])
	}
	if b := got["kernel.txt"]; len(b) > 16<<20 || len(b) < 15<<20 || !strings.Contains(b[len(b)-800:], "line 39999 ") {
		t.Errorf("%d bytes", len(b))
	}
	s := got["system.txt"]
	if n := strings.Count(s, " sudo["); n != 150 || strings.Count(s, " sshd[") != journalLines/2 || !strings.HasSuffix(s, "line 149999\n") || !strings.HasSuffix(strings.SplitN(s, "\n", 2)[0], "sudo[7]: line 0") {
		t.Errorf("%d lines of sudo", n)
	}
	if want := entry(8, "rtpengine", "line 8") + entry(9, "rtpengine", "line 9"); got["rtpengine.txt"] != want {
		t.Errorf("%q", got["rtpengine.txt"])
	}
	for _, want := range []string{"kamailio.txt: it begins at 2026-12-23T10:00:05Z: the older lines are left out (there are more than 200000 lines", "kernel.txt: it begins at 2026-12-23T10:00:", "the limit of its size", "system.txt: sshd wrote more than half",
		"rtpengine.txt: it begins at 2026-12-23T10:00:00Z: the older lines are left out (the time for it was over)"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no %q in\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "osbc.txt") {
		t.Error(notes)
	}
}

// The journal of the node itself can begin later than the time that is asked for.
func TestAJournalThatIsYoungerIsTold(t *testing.T) {
	for _, c := range []struct {
		from time.Duration // before the first line
		told bool
	}{{time.Minute, false}, {time.Hour, true}} {
		h := full(t)
		first := entry(0, "systemd", "first")
		h.env.Run = func(_ context.Context, w io.Writer, p string, args ...string) error {
			text := ""
			if p == "journalctl" && slices.Contains(args, "--lines=1") && !slices.Contains(args, "--reverse") {
				text = first
			}
			_, err := io.WriteString(w, text)
			return err
		}
		h.ask(func(r *support.Request) { r.From = now.Add(-2*time.Hour - c.from) })
		_, st := h.made()
		if got := strings.Contains(journalNotes(st), "goes back to 2026-12-23T10:00:00Z only"); got != c.told {
			t.Errorf("%v: %q", c.from, journalNotes(st))
		}
	}
}

// A private key whose lines are in two pieces, which no file of this node has, with the beginning in the older one.
func TestAKeyOverTheBorderOfAPieceIsCut(t *testing.T) {
	line := strings.Repeat("Zz9xQ", 12) + "abcd"
	h := full(t)
	for _, newer := range []int{1, 10, 30, 49} { // lines of the key that are in the newer piece
		var b strings.Builder // the newest first
		for b.Len() < journalPiece-newer*len(entry(0, "f", line)) {
			b.WriteString(entry(9, "x", strings.Repeat("words and more ", 20)))
		}
		plain := strings.Count(b.String(), "\n") + 1000
		b.WriteString(strings.Repeat(entry(5, "f", line), 50) + entry(5, "f", "-----BEGIN PRIVATE KEY-----") + strings.Repeat(entry(1, "x", "a plain line"), 1000))
		h.journals(func(_ context.Context, w io.Writer, _ string) error {
			_, err := io.WriteString(w, b.String())
			return err
		})
		got, notes := h.newestOf(sources[1], commandLimit)
		if n := strings.Count(got, line); n != 0 || !strings.Contains(notes, "the text of 50 lines of private keys was cut") {
			t.Errorf("%d in the newer piece: %d of 50 lines are there, %q", newer, n, notes)
		}
		if n := strings.Count(got, "words and more \n") + strings.Count(got, "a plain line\n"); n != plain || !strings.Contains(got, "[private key removed]") {
			t.Errorf("%d in the newer piece: %d of %d other lines", newer, n, plain)
		}
	}
}

// The beginning of a key is older than what was read: its lines go also when they end a piece and few or no lines are before it.
func TestAKeyWithoutItsBeginningIsCut(t *testing.T) {
	line := strings.Repeat("Zz9xQ", 12) + "abcd"
	h := full(t)
	for _, older := range []int{0, 3, 50} {
		var b strings.Builder
		for b.Len() < journalPiece-30*len(entry(0, "f", line)) {
			b.WriteString(entry(9, "x", strings.Repeat("words and more ", 20)))
		}
		b.WriteString(strings.Repeat(entry(5, "f", line), 30) + strings.Repeat(entry(1, "x", "a plain line"), older))
		h.journals(func(_ context.Context, w io.Writer, _ string) error {
			_, err := io.WriteString(w, b.String())
			return err
		})
		got, _ := h.newestOf(sources[1], commandLimit)
		if n := strings.Count(got, line); n != 0 || strings.Count(got, "a plain line\n") != older {
			t.Errorf("%d older lines: %d of 30 lines are there", older, n)
		}
	}
}

// One program that floods: half of the bytes at most, and the beginning of a key stays, or the text of the key behind it would not be known as one.
func TestTheShareOfAProgram(t *testing.T) {
	h := full(t)
	s := sources[0]
	s.max = 1 << 20
	line, fat := strings.Repeat("Zz9xQ", 12)+"abcd", strings.Repeat("words ", 800)
	h.journals(func(_ context.Context, w io.Writer, _ string) error {
		_, err := io.WriteString(w, strings.Repeat(entry(9, "osbc-files", line), 5)+strings.Repeat(entry(8, "osbc-loud", fat), 300)+entry(7, "osbc-loud", "-----BEGIN PRIVATE KEY-----")+entry(6, "osbc-loud", "gone")+entry(5, "osbc-quiet", "still here"))
		return err
	})
	got, notes := h.newestOf(s, commandLimit)
	if n := strings.Count(got, "osbc-loud") * len(entry(8, "osbc-loud", fat)); n > 1<<19+6000 || n < 1<<19-6000 {
		t.Errorf("%d bytes of the loud one", n)
	}
	if !strings.Contains(got, "[private key removed]") || strings.Contains(got, line) || strings.Contains(got, "gone") || !strings.Contains(got, "still here") || !strings.Contains(notes, "osbc-loud wrote more than half") || strings.Contains(notes, "not whole") {
		t.Errorf("%.300s\n%s", got, notes)
	}
}

// An entry of many lines has 1 MB, and what is left out of it is told.
func TestAnEntryHasALimit(t *testing.T) {
	h := full(t)
	further := "    " + strings.Repeat("words ", 20) + "\n"
	const n = 10000
	h.journals(func(_ context.Context, w io.Writer, _ string) error {
		_, err := io.WriteString(w, entry(2, "x", "the newest")+entry(1, "x", "a long one")+strings.Repeat(further, n)+entry(0, "x", "the oldest"))
		return err
	})
	got, notes := h.newestOf(sources[1], commandLimit)
	kept := strings.Count(got, further)
	if kept < 1<<20/len(further)-5 || kept > 1<<20/len(further) || !strings.Contains(got, "the newest") || !strings.Contains(got, "the oldest") || !strings.Contains(notes, fmt.Sprintf("%d lines of entries with more than 1 MB were left out", n-kept)) {
		t.Errorf("%d lines, %s", kept, notes)
	}
}

// journalctl gives fewer lines than there were: its files were deleted while it read them, or are damaged.
func TestLinesTheJournalLostAreTold(t *testing.T) {
	first := entry(0, "x", "the first")
	for name, c := range map[string]struct {
		first string
		err   error
		want  string
	}{
		"deleted, with an error": {first, &Said{Err: errors.New("exit status 1"), Text: "Failed to iterate through journal: Bad message"}, "not whole: exit status 1: Failed to iterate through journal: Bad message. It begins at 2026-12-23T10:00:05Z"},
		"deleted, without one":   {first, nil, "its oldest files were deleted while it was read. It begins at 2026-12-23T10:00:05Z"},
		"damaged":                {"", &Said{Text: "x.journal is truncated, ignoring file.\ny.journal corrupted, ignoring file."}, "cannot be read: x.journal is truncated, ignoring file.; y.journal"},
		"whole":                  {entry(5000, "x", "line"), nil, ""},
		"not known":              {"", nil, ""},
	} {
		h := full(t)
		h.oldest = c.first
		h.journals(func(_ context.Context, w io.Writer, _ string) error {
			_, _ = io.WriteString(w, entry(6000, "x", "line")+entry(5000, "x", "line"))
			return c.err
		})
		got, notes := h.newestOf(sources[1], commandLimit)
		if strings.Count(got, "line") != 2 || !strings.Contains(notes, c.want) || c.want == "" && strings.TrimSpace(notes) != "" {
			t.Errorf("%s: %q", name, notes)
		}
	}
}

// The disk fills up, or the time is over, while the journal is read: the newest lines are there, and the bundle ends in order.
func TestTheJournalStopsInOrder(t *testing.T) {
	for _, why := range []string{"nearly full", "time for a bundle is over"} {
		h := full(t)
		clock, lines := now, 0
		h.env.Now = func() time.Time { return clock }
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h.journals(func(_ context.Context, w io.Writer, file string) error {
			if file != "osbc.txt" {
				return nil
			}
			return long(w, 1000, func(i int) string {
				if lines++; lines == 200 {
					if why == "nearly full" {
						h.free = stopFree - 1
					} else {
						cancel()
					}
				}
				clock = clock.Add(100 * time.Millisecond)
				return entry(i, "osbc-api", "line")
			})
		})
		h.ask(nil)
		if err := Handle(ctx, h.spool, h.state, h.env); err != nil {
			t.Fatal(err)
		}
		got, st := h.open()
		if n := strings.Count(got["journal/osbc.txt"], "\n"); n < 190 || n > 215 || !strings.HasSuffix(got["journal/osbc.txt"], entry(999, "osbc-api", "line")) || got["contents.json"] == "" || !strings.Contains(journalNotes(st), why) {
			t.Errorf("%s: %d lines, %s", why, n, journalNotes(st))
		}
	}
}

// Free disk is looked at while a program takes its time and what it writes is little.
func TestTheDiskIsLookedAtEverySecond(t *testing.T) {
	h := full(t)
	clock := now
	h.env.Now = func() time.Time { return clock }
	looked := 0
	h.env.Free = func(string) (uint64, error) { looked++; return h.free, nil }
	h.env.Run = func(_ context.Context, w io.Writer, p string, _ ...string) error {
		if p != "ps" {
			return nil
		}
		for i := range 100 {
			if i == 50 {
				h.free = stopFree - 1
			}
			clock = clock.Add(100 * time.Millisecond)
			if _, err := fmt.Fprintf(w, "line %d\n", i); err != nil {
				return err
			}
		}
		return nil
	}
	h.ask(nil)
	got, st := h.made()
	if n := strings.Count(got["system/processes.txt"], "\n"); n < 50 || n > 61 {
		t.Errorf("%d lines", n)
	}
	if looked > 40 {
		t.Errorf("it was looked at %d times", looked)
	}
	if !strings.Contains(journalNotes(st), "nearly full") {
		t.Errorf("%+v", st.Parts)
	}
}

// The full example of a configuration, with everything a node has in it: nothing of it is a secret, and every document can be read.
func TestEveryDocumentCanBeRead(t *testing.T) {
	b, err := os.ReadFile("../../configdoc/testdata/v1_full.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := configdoc.Import(b, config.Config{}, configdoc.ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatal(err)
	}
	h := full(t)
	h.commit(res.Config)
	for p, text := range map[string]string{ //nolint:gosec // no key of anything
		"/etc/rtpengine/rtpengine.conf": "[rtpengine]\nredis = Zq7planted99@127.0.0.1:6379/1\nno-redis-required = true\nredis-num-threads = 4\n", "/etc/valkey/sentinel.conf": "# the password is also used for sentinel, and a password was required\n",
		"/etc/osbc-ha/short": "true\n", "/etc/osbc-ha/number": "911\n", "/etc/osbc-ha/word": "none\n",
	} {
		h.put(p, text)
	}
	h.ask(nil)
	got, st := h.made()
	n := 0
	for name, text := range got {
		if strings.HasSuffix(name, ".json") {
			n++
			if !json.Valid([]byte(text)) {
				t.Errorf("%s cannot be read: %.300s", name, text)
			}
		}
		if strings.Contains(text, "Zq7planted99") {
			t.Errorf("%s has a secret", name)
		}
	}
	if n < 12 || !strings.Contains(got["calls/calls.jsonl"], `"answered":true`) || !strings.Contains(got["calls/calls.jsonl"], `"called_number":"911"`) {
		t.Errorf("%d documents, %s", n, got["calls/calls.jsonl"])
	}
	for _, p := range st.Parts {
		if p.Removed != 0 {
			t.Errorf("%s: %d places were cut", p.ID, p.Removed)
		}
	}
	if !strings.Contains(strings.Join(st.Parts[0].Notes, " "), "3 secrets of this SBC are too short or too ordinary") {
		t.Error(st.Parts[0].Notes)
	}
}

func TestTheEndOfEveryRequestIsKept(t *testing.T) {
	h := full(t)
	var ids []string
	for range 3 {
		h.ask(nil)
		_, st := h.made()
		ids = append(ids, st.ID)
	}
	st, err := h.client().Status()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if e, ok := st.EndOf(id); !ok || e.State != support.StateDone || len(e.SHA256) != 64 || e.Size == 0 {
			t.Errorf("%+v", e)
		}
	}
	// the power went away while one was made: it is known at once, and stays known when the next one follows
	lost := support.Status{State: support.StateRunning, ID: strings.Repeat("a", 32), Started: now, Ends: st.Ends}
	if err := writeState(h.state, lost); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	c.Run = filepath.Join(t.TempDir(), "gone")
	if st, _ := c.Status(); st.State != support.StateFailed || st.Detail != support.Interrupted {
		t.Errorf("%+v", st)
	}
	c.Run = t.TempDir()
	if st, _ := c.Status(); st.State != support.StateRunning {
		t.Errorf("%+v", st)
	}
	if _, err := h.client().Ask(support.Request{Action: support.ActionDelete, By: "alice"}, nil); !errors.Is(err, support.ErrBusy) {
		t.Errorf("%v", err)
	}
	b, _ := json.Marshal(support.Request{ID: strings.Repeat("b", 32), Action: support.ActionDelete, By: "alice"})
	if err := os.WriteFile(filepath.Join(h.spool, support.RequestFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Handle(context.Background(), h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	if st, _ = h.client().Status(); st.State != support.StateNone || len(st.Ends) != 4 {
		t.Errorf("%+v", st)
	}
	if e, ok := st.EndOf(lost.ID); !ok || e.Detail != support.Interrupted {
		t.Errorf("%+v", e)
	}
	for range 100 {
		st.End()
	}
	if len(st.Ends) != 50 {
		t.Errorf("%d ends", len(st.Ends))
	}
}

// timeService answers as chronyd does.
func timeService(t *testing.T) string { return timeServiceWith(t, 1, nil) }

// timeServiceWith has so many sources, and an answer can be changed: nil is none at all.
func timeServiceWith(t *testing.T, sources uint32, change func(command uint16, a []byte) [][]byte) string {
	t.Helper()
	var lc net.ListenConfig
	c, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		q := make([]byte, 2048)
		lost := false
		for {
			n, from, err := c.ReadFrom(q)
			if err != nil {
				return
			}
			if !lost { // the first one gets no answer
				lost = true
				continue
			}
			be := binary.BigEndian
			var d []byte
			f := func(v float64) {
				frac, exp := math.Frexp(v)
				d = be.AppendUint32(d, uint32(int32(exp)+1)<<25|uint32(int32(frac*(1<<24)))&(1<<25-1)) //nolint:gosec // the bits of the protocol
			}
			addr := func() {
				d = append(d, 192, 0, 2, 123, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0)
			}
			switch be.Uint16(q[4:]) {
			case chronyTracking:
				d = be.AppendUint32(d, 0xC000027B)
				addr()
				d = be.AppendUint16(be.AppendUint16(d, 2), 0)
				d = be.AppendUint32(be.AppendUint32(be.AppendUint32(d, 0), uint32(now.Unix())), 5) //nolint:gosec // it is positive
				for _, v := range []float64{0.5, -0.25, 0.125, -12.5, 0, 1, 0.01, 0.02, 64} {
					f(v)
				}
			case chronySources:
				d = be.AppendUint32(d, sources)
			case chronySource:
				addr()
				for _, v := range []uint16{6, 2, 0, 0, 0, 0o377} {
					d = be.AppendUint16(d, v)
				}
				d = be.AppendUint32(d, 17)
				f(0.001)
				f(0.002)
				f(0.003)
			}
			a := make([]byte, chronyHead)
			a[0], a[1] = chronyVersion, 2
			copy(a[4:6], q[4:6])
			be.PutUint16(a[6:], map[uint16]uint16{chronyTracking: 5, chronySources: 2, chronySource: 3}[be.Uint16(q[4:])])
			copy(a[16:20], q[8:12])
			if a = append(a, d...); n < len(a) {
				continue
			}
			all := [][]byte{a}
			if change != nil {
				all = change(be.Uint16(q[4:]), a)
			}
			for _, a := range all {
				_, _ = c.WriteTo(a, from)
			}
		}
	}()
	return c.LocalAddr().String()
}

func TestTheStateOfTheTimeServiceIsRead(t *testing.T) {
	st, err := chronyState(context.Background(), timeService(t))
	if err != nil {
		t.Fatal(err)
	}
	k := st.Tracking
	if k.Source != "192.0.2.123" || k.Stratum != 2 || k.Leap != "normal" || k.ReferenceTime.Unix() != now.Unix() || math.Abs(k.Correction-0.5) > 1e-6 || math.Abs(k.LastOffset+0.25) > 1e-6 || math.Abs(k.FrequencyPPM+12.5) > 1e-5 || math.Abs(k.UpdateInterval-64) > 1e-4 {
		t.Errorf("%+v", k)
	}
	if len(st.Sources) != 1 || st.Sources[0].State != "selected" || st.Sources[0].Reachability != "377" || st.Sources[0].LastSample != 17 || math.Abs(st.Sources[0].Measured-0.001) > 1e-6 || math.Abs(st.Sources[0].Offset-0.002) > 1e-6 || math.Abs(st.Sources[0].Error-0.003) > 1e-6 {
		t.Errorf("%+v", st.Sources)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := chronyState(ctx, "127.0.0.1:1"); err == nil {
		t.Error("nobody answers, and no error")
	}
}

func TestAnAnswerOfTheTimeServiceIsChecked(t *testing.T) {
	with := func(at int, v ...byte) func(uint16, []byte) [][]byte {
		return func(_ uint16, a []byte) [][]byte { copy(a[at:], v); return [][]byte{a} }
	}
	for name, c := range map[string]struct {
		change func(uint16, []byte) [][]byte
		want   string
	}{
		"another kind": {with(6, 0, 9), "another answer (9)"},
		"refused":      {with(8, 0, 3), "refused the question (3)"},
		"too short":    {func(_ uint16, a []byte) [][]byte { return [][]byte{a[:len(a)-1]} }, "too short"},
	} {
		if _, err := chronyState(context.Background(), timeServiceWith(t, 1, c.change)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the answer to another question comes first, and 1000 sources are too many
	addr := timeServiceWith(t, 1000, func(_ uint16, a []byte) [][]byte {
		other := bytes.Clone(a)
		other[16] ^= 1
		copy(other[chronyHead:], "rubbish")
		return [][]byte{other, a}
	})
	st, err := chronyState(context.Background(), addr)
	if err != nil || st.Tracking.ReferenceID != "C000027B" || len(st.Sources) != 64 || st.Sources[63].Address != "192.0.2.123" {
		t.Errorf("%v %+v", err, st)
	}
	// a time that cannot be written is left out, and the rest stays
	for _, high := range [][]byte{{0x7f, 0, 0, 0}, {0xf0, 0, 0, 0}} {
		st, err = chronyState(context.Background(), timeServiceWith(t, 1, func(command uint16, a []byte) [][]byte {
			if command == chronyTracking {
				copy(a[chronyHead+28:], high)
			}
			return [][]byte{a}
		}))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := json.Marshal(st); err != nil || strings.Contains(string(b), "reference_time") || !strings.Contains(string(b), "C000027B") {
			t.Errorf("%s %v", b, err)
		}
	}
}

// Before the old bundle is deleted a failure leaves it as it is; after that, the state says that there is none.
func TestAFailureAfterTheBeginningIsTheState(t *testing.T) {
	h := full(t)
	if err := os.MkdirAll(filepath.Join(h.state, support.BundleFile, "x"), 0o700); err != nil { // it cannot be deleted
		t.Fatal(err)
	}
	if err := writeState(h.state, support.Status{State: support.StateDone, ID: strings.Repeat("a", 32), Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	h.ask(nil)
	if err := Handle(context.Background(), h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	st, err := h.client().Status()
	if err != nil || st.State != support.StateFailed || !strings.Contains(st.Detail, "cannot be deleted") || st.Refused() != nil || len(st.Ends) != 1 {
		t.Errorf("%+v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(h.state, tmpBundle)); err == nil {
		t.Error("the new one is still there")
	}
}

func TestTheRoomOfTheOldBundleIsCounted(t *testing.T) {
	h := full(t)
	h.ask(nil)
	_, old := h.made()
	h.free = startFree - uint64(old.Size) - 1 //nolint:gosec // it is not negative
	h.ask(nil)
	if _, st := h.made(); st.ID != old.ID || st.Refused() == nil {
		t.Errorf("one byte too few: %+v", st)
	}
	h.free++
	h.ask(nil)
	if _, st := h.made(); st.ID == old.ID {
		t.Errorf("enough with the room of the old one: %+v", st.Refused())
	}
}

func TestAFileThatOthersCanWriteIsNotTaken(t *testing.T) {
	for _, mode := range []os.FileMode{0o620, 0o602} {
		h := full(t)
		h.ask(nil)
		if err := os.Chmod(filepath.Join(h.spool, support.RequestFile), mode); err != nil {
			t.Fatal(err)
		}
		if err := Handle(context.Background(), h.spool, h.state, h.env); err == nil {
			t.Errorf("%o: taken", mode)
		}
		if _, err := os.Lstat(filepath.Join(h.spool, support.RequestFile)); err == nil {
			t.Errorf("%o: it is still there", mode)
		}
	}
}
