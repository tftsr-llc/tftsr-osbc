// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func fileConfig() Config {
	c := testConfig()
	c.MaxMessage = 16
	c.FileTypes, c.MaxFile = []string{"image/jpeg"}, 1000
	return c
}

// chunk is one chunk of a message of a type: its data at from (1 based) of total.
func (e *endpoint) chunk(id, ct string, from, total int, data string, flag byte) *Frame {
	f := e.request("SEND", "Message-ID", id, "Byte-Range", fmt.Sprintf("%d-%d/%d", from, from+len(data)-1, total), "Content-Type", ct)
	f.Body, f.Flag = []byte(data), flag
	return f
}

func TestAFileCrossesUpToItsOwnLimitAndATextDoesNot(t *testing.T) {
	g := newRig(t, fileConfig())
	caller, trunk, _ := g.pair()
	body := strings.Repeat("j", 500)
	caller.write(caller.chunk("f1", "image/jpeg", 1, 500, body, '$'))
	if got := trunk.read(); got.Method != "SEND" || string(got.Body) != body || got.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("%+v", got)
	}
	for name, f := range map[string]*Frame{
		"a text over the text limit": caller.chunk("t1", "text/plain", 1, 500, body, '$'),
		"a file over the file limit": caller.chunk("f2", "image/jpeg", 1, 1001, "j", '+'),
	} {
		caller.write(f)
		if r := caller.read(); r.Status != 413 {
			t.Errorf("%s: %d", name, r.Status)
		}
	}
	other := caller.chunk("v1", "video/mp4", 1, 4, "vvvv", '$')
	caller.write(other)
	if r := caller.read(); r.Status != 415 {
		t.Errorf("%d", r.Status)
	}
}

// The limit is of the type: a message keeps the one it began with, or the larger limit would be borrowed for the smaller type.
func TestAMessageDoesNotChangeItsTypeBetweenChunks(t *testing.T) {
	g := newRig(t, fileConfig())
	caller, trunk, _ := g.pair()
	caller.write(caller.chunk("m", "text/plain", 1, 500, "0123456789", '+'))
	if r := caller.read(); r.Status != 413 {
		t.Fatalf("%d", r.Status) // the total is over the text limit
	}
	caller.write(caller.chunk("m", "image/jpeg", 1, 500, "0123456789", '+'))
	trunk.read()
	caller.write(caller.chunk("m", "text/plain", 11, 16, "abcdef", '$'))
	if r := caller.read(); r.Status != 415 {
		t.Fatalf("%d", r.Status)
	}
}

// A file is many chunks sent without waiting: they are slowed to the relay's pace, not refused, and they use none of what a text may send.
func TestTheChunksOfAFileArePacedAndNotRefused(t *testing.T) {
	cfg := fileConfig()
	cfg.RequestsPerSecond, cfg.Burst, cfg.MaxPending = 1, 2, 32
	cfg.FileChunksPerSecond = 100
	cfg.TransactionTimeout = 5 * time.Second
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	const n = 120 // beyond the burst and the pending requests of text
	start := time.Now()
	go func() {
		for i := range n {
			flag := byte('+')
			if i == n-1 {
				flag = '$'
			}
			f := caller.chunk("big", "image/jpeg", i*4+1, n*4, "data", flag)
			f.TID = fmt.Sprintf("file%04d", i)
			if _, err := f.WriteTo(caller.conn); err != nil {
				return
			}
		}
	}()
	var got []string
	for range n {
		f := trunk.read()
		got = append(got, f.Get("Byte-Range"))
	}
	if !slices.Contains(got, fmt.Sprintf("%d-%d/%d", n*4-3, n*4, n*4)) {
		t.Fatal("the file did not arrive whole")
	}
	if took := time.Since(start); took < 100*time.Millisecond {
		t.Errorf("%d chunks in %v: not paced", n, took)
	}
	if st := g.relay.Stats(); st.RefusedRate != 0 {
		t.Errorf("%+v", st)
	}
	caller.write(caller.text("t", "still here"))
	if f := trunk.read(); string(f.Body) != "still here" {
		t.Fatalf("%+v", f)
	}
}

func TestTheDescriptionsOfACallNameTheFileTypes(t *testing.T) {
	_, srv := callServer(t, fileConfig())
	offer := strings.Replace(callerOffer("active"), "a=accept-types:text/plain message/imdn+xml", "a=accept-types:image/jpeg text/plain video/mp4", 1)
	r := post(t, srv.URL+"/v1/calls", offerHeaders(), offer, "application/sdp")
	if r.code != 200 || !strings.Contains(r.body, "a=accept-types:image/jpeg text/plain\r\n") {
		t.Fatalf("%d %q", r.code, r.body)
	}
}

const fileAttrs = "a=sendonly\r\na=file-selector:name:\"help me.jpg\" type:image/jpeg size:500 hash:sha-1:72:24:5F:E8\r\na=file-transfer-id:vBnG916bdberum2fFEABR1FR3ExZMUrd\r\n" +
	"a=file-disposition:attachment\r\na=file-date:creation:\"Mon, 15 May 2026 15:01:31 +0300\"\r\na=file-range:1-500\r\n"

// What says which file is offered, and which way it goes, crosses with the description; nothing of it names an address of the relay's peers.
func TestTheDescriptionOfAFileCrosses(t *testing.T) {
	_, srv := callServer(t, fileConfig())
	offer := strings.Replace(callerOffer("active"), "text/plain message/imdn+xml", "image/jpeg", 1) + fileAttrs + "a=file-icon:cid:x@example.com\r\n"
	r := post(t, srv.URL+"/v1/calls", offerHeaders(), offer, "application/sdp")
	if r.code != 200 || !strings.HasSuffix(r.body, fileAttrs) || strings.Contains(r.body, "file-icon") {
		t.Fatalf("%d %q", r.code, r.body)
	}
	back := strings.Replace(fileAttrs, "sendonly", "recvonly", 1)
	a := post(t, srv.URL+"/v1/calls/"+r.session+"/answer", nil, strings.Replace(trunkAnswer("active"), "text/plain", "image/jpeg", 1)+back, "application/sdp")
	if a.code != 200 || !strings.HasSuffix(a.body, back) {
		t.Fatalf("%d %q", a.code, a.body)
	}
}

func TestAFileDescriptionIsRefusedWhereItMayNotCross(t *testing.T) {
	offer := strings.Replace(callerOffer("active"), "text/plain message/imdn+xml", "image/jpeg text/plain", 1)
	_, off := callServer(t, testConfig())
	_, on := callServer(t, fileConfig())
	for name, c := range map[string]struct {
		url, extra string
	}{
		"files are off: a selector":  {off.URL, "a=file-selector:type:image/jpeg size:5\r\n"},
		"files are off: a direction": {off.URL, "a=sendonly\r\n"},
		"a type that does not cross": {on.URL, "a=file-selector:type:video/mp4 size:5\r\n"},
		"a file over the limit":      {on.URL, "a=file-selector:type:image/jpeg size:1001\r\n"},
		"two directions":             {on.URL, "a=sendonly\r\na=recvonly\r\n"},
		"inactive":                   {on.URL, "a=inactive\r\n"},
		"two selectors":              {on.URL, "a=file-selector:size:1\r\na=file-selector:size:1\r\n"},
		"an unknown selector":        {on.URL, "a=file-selector:url:http://198.51.100.1/x\r\n"},
		"a name that does not end":   {on.URL, "a=file-selector:name:\"x size:1\r\n"},
		"a disposition of its own":   {on.URL, "a=file-disposition:198.51.100.1\r\n"},
		"an identifier with a space": {on.URL, "a=file-transfer-id:a b\r\n"},
		"a range that is none":       {on.URL, "a=file-range:x\r\n"},
		"a date that is none":        {on.URL, "a=file-date:http://x\r\n"},
	} {
		if r := post(t, c.url+"/v1/calls", offerHeaders(), offer+c.extra, "application/sdp"); r.code == 200 {
			t.Errorf("%s: %q", name, r.body)
		}
	}
}

// The delivery reports of a file's messages come back on the other leg. They have a room of their own: what the dispatcher may send is not used up by them.
func TestReportsDoNotUseWhatTheOtherSideMaySend(t *testing.T) {
	cfg := fileConfig()
	cfg.RequestsPerSecond, cfg.Burst = 1, 3
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := range 30 {
		f := caller.chunk(fmt.Sprintf("p%d", i), "image/jpeg", 1, 4, "data", '$')
		f.Set("Success-Report", "yes")
		f.Set("Failure-Report", "no")
		caller.write(f)
		got := trunk.read()
		rep := trunk.request("REPORT", "Message-ID", got.Get("Message-ID"), "Byte-Range", "1-4/4", "Status", "000 200 OK")
		trunk.write(rep)
		if back := caller.read(); back.Method != "REPORT" {
			t.Fatalf("report %d: %+v", i, back)
		}
	}
	trunk.write(trunk.text("t", "help is coming"))
	if got := caller.read(); got.Method != "SEND" || string(got.Body) != "help is coming" {
		t.Fatalf("%+v", got)
	}
}

// Files are paced by their bytes too: a leg that is faster than its own pace waits.
func TestFilesArePacedByBytes(t *testing.T) {
	cfg := fileConfig()
	cfg.MaxFile, cfg.FileChunksPerSecond, cfg.FileBytesPerSecond = 1<<20, 10000, 100000
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	body := strings.Repeat("d", 50000)
	start := time.Now()
	for i := range 3 {
		f := caller.chunk(fmt.Sprintf("m%d", i), "image/jpeg", 1, len(body), body, '$')
		f.Set("Failure-Report", "no")
		caller.write(f)
	}
	for range 3 {
		trunk.read()
	}
	// a second's worth (100000) may go at once, the third chunk waits for half a second of the rate
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Errorf("%v", took)
	}
}

func TestTheByteAllowanceIsSpentAndRefilled(t *testing.T) {
	var b byteBucket
	now := time.Now()
	if w := b.take(now, 1<<20, 1<<20); w != 0 {
		t.Fatal("the first second's worth waits", w)
	}
	if w := b.take(now, 1<<20, 1<<19); w < 400*time.Millisecond || w > 600*time.Millisecond {
		t.Fatal("half a second of it", w)
	}
	if w := b.take(now.Add(time.Second), 1<<20, 1<<19); w != 0 {
		t.Fatal("refilled", w)
	}
}

// What other sessions send does not stall a caller: a file chunk that would wait too long for the relay's budget is refused, and the text behind it crosses.
func TestTheRelaysFileBudgetDoesNotHoldUpTexts(t *testing.T) {
	cfg := fileConfig()
	cfg.MaxFile, cfg.FileBytesPerSecondAll = 1<<20, 65536
	g := newRig(t, cfg)
	body := strings.Repeat("d", 60000)
	send := func(e *endpoint) {
		f := e.chunk("m", "image/jpeg", 1, len(body), body, '$')
		f.Set("Failure-Report", "partial")
		e.write(f)
	}
	type pair struct{ caller, trunk *endpoint }
	var others []pair
	for range 4 {
		c, tr, _ := g.pair()
		others = append(others, pair{c, tr})
	}
	caller, trunk, _ := g.pair()
	for _, p := range others {
		send(p.caller)
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	for i := range 5 {
		f := caller.chunk(fmt.Sprintf("v%d", i), "image/jpeg", 1, len(body), body, '$')
		f.Set("Failure-Report", "partial")
		caller.write(f)
	}
	caller.write(caller.text("t", "help"))
	for range 5 {
		if r := caller.read(); r.Status != 403 {
			t.Fatalf("a chunk: %+v", r)
		}
	}
	if f := trunk.read(); string(f.Body) != "help" {
		t.Fatalf("%+v", f)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("the text took %v", took)
	}
}

func TestTheByteAllowanceRefusesAWaitThatIsTooLong(t *testing.T) {
	var b byteBucket
	now := time.Now()
	if _, ok := b.takeWithin(now, 1000, 1500, time.Second); !ok {
		t.Fatal("half a second")
	}
	if _, ok := b.takeWithin(now, 1000, 1000, time.Second); ok {
		t.Fatal("a second and a half")
	}
	if w, ok := b.takeWithin(now, 1000, 500, time.Second); !ok || w != time.Second {
		t.Fatal("what was refused is not owed", w, ok)
	}
}

// A leg that has been sent no file may report no more often than it may say anything.
func TestReportsAreFewWhereNoFileWasSent(t *testing.T) {
	cfg := fileConfig()
	cfg.RequestsPerSecond, cfg.Burst = 1, 3
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for range 10 {
		caller.write(caller.request("REPORT", "Message-ID", "x", "Byte-Range", "1-4/4", "Status", "000 200 OK"))
	}
	caller.write(caller.text("t", "end"))
	n := 0
	for f := trunk.read(); f.Method == "REPORT"; f = trunk.read() {
		n++
	}
	if n > 4 {
		t.Errorf("%d reports crossed", n)
	}
}

// A file of which a chunk was refused for the relay's budget is over: no later chunk of it crosses, or the receiver would have a file with a hole.
func TestARefusedFileDoesNotGoOnWithAHole(t *testing.T) {
	cfg := fileConfig()
	cfg.MaxFile, cfg.FileBytesPerSecondAll = 1<<20, 65536
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	body := strings.Repeat("d", 40000)
	first := caller.chunk("a", "image/jpeg", 1, len(body), body, '$')
	first.Set("Failure-Report", "no")
	caller.write(first)
	trunk.read()
	refused := caller.chunk("b", "image/jpeg", 1, 80000, body, '+')
	refused.Set("Failure-Report", "no")
	caller.write(refused)
	time.Sleep(1100 * time.Millisecond) // the budget is there again
	caller.write(caller.chunk("b", "image/jpeg", 40001, 80000, "tail", '$'))
	if r := caller.read(); r.Status != 413 {
		t.Fatalf("%+v", r)
	}
	caller.write(caller.text("t", "next"))
	if f := trunk.read(); string(f.Body) != "next" {
		t.Fatalf("%+v", f)
	}
	if st := g.relay.Stats(); st.RefusedRate != 1 || st.RefusedPolicy != 1 {
		t.Errorf("one refusal for pace, one for the file that is over: %+v", st)
	}
}
