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
	r.newestOf(s, limit, append([]string{"--reverse"}, s.what...))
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

// A private key whose lines are in two pieces, and one whose beginning is left out.
func TestAKeyOverTheBorderOfAPieceIsCut(t *testing.T) {
	raw, err := os.ReadFile("../testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Split(strings.TrimSpace(string(raw[bytes.Index(raw, []byte("-----BEGIN")):])), "\n")
	fat := strings.Repeat("words and more ", 20)
	h := full(t)
	for _, shift := range []int{0, 7, 20, len(key) - 2} {
		var all []string
		for i := range 40000 { // about 14 MB
			all = append(all, entry(i, "x", fat))
		}
		all = append(all[:shift:shift], all[shift:]...)
		size, at := 0, 0
		for at = len(all) - 1; size < journalPiece; at-- { // the border of the first piece, counted from the end
			size += len(all[at])
		}
		var mixed []string
		mixed = append(mixed, all[:at-len(key)+shift]...)
		for i, l := range key {
			mixed = append(mixed, entry(at+i, "osbc-files", l))
		}
		mixed = append(mixed, all[at-len(key)+shift:]...)
		mixed = append([]string{entry(0, "osbc-files", key[3]), entry(0, "osbc-files", key[4])}, mixed...) // the rest of a key whose beginning is older than the time asked for
		h.journals(func(_ context.Context, w io.Writer, _ string) error {
			return long(w, len(mixed), func(i int) string { return mixed[i] })
		})
		got, notes := h.newestOf(sources[1], commandLimit)
		if n := strings.Count(got, "\n"); n != len(mixed) {
			t.Errorf("%d lines of %d", n, len(mixed))
		}
		for _, l := range key[1 : len(key)-1] {
			if strings.Contains(got, l) {
				t.Errorf("shift %d: a line of the key is there", shift)
				break
			}
		}
		if !strings.Contains(notes, "lines of private keys") {
			t.Error(notes)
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
	if !strings.Contains(journalNotes(st), "3 secrets of this SBC are too short or too ordinary") {
		t.Error(journalNotes(st))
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
func timeService(t *testing.T) string {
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
				d = be.AppendUint32(d, 1)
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
			copy(a[16:20], q[8:12])
			if a = append(a, d...); n >= len(a) {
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
