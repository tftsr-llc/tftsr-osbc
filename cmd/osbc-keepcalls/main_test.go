// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

func command(t *testing.T, script, what string, more ...string) (code int, dir, stdout, stderr string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kamailio.cfg"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "calls"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code = run(t.Context(), append([]string{what, "-dir", filepath.Join(dir, "calls"), "-script", filepath.Join(dir, "kamailio.cfg"), "-result", filepath.Join(dir, "result.json"),
		"-drained", filepath.Join(dir, "drained.json"), "-now", filepath.Join(dir, "now.json"), "-socket", filepath.Join(dir, "none"), "-ha-status", filepath.Join(dir, "none")}, more...), &out, &errs)
	return code, dir, out.String(), errs.String()
}

func TestTheFirstStartHasEmptyTables(t *testing.T) {
	code, dir, out, errs := command(t, keepcalls.Plan{Licensed: "licensed", Topology: true}.Line()+"\n", "restore")
	if code != 0 || out != "" || errs != "" {
		t.Fatal(code, out, errs)
	}
	for _, n := range []string{"version", "dialog", "dialog_vars", "calls", "topo"} {
		if fi, err := os.Stat(filepath.Join(dir, "calls", n)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v", n, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "result.json")); err != nil {
		t.Error(err)
	}
}

// The script of the release before has no line for this command, and reads none of the tables.
func TestAScriptOfAnotherReleaseIsLeftAlone(t *testing.T) {
	code, dir, _, errs := command(t, "#!KAMAILIO\n", "restore")
	if e, _ := os.ReadDir(filepath.Join(dir, "calls")); code != 1 || errs == "" || len(e) != 0 {
		t.Error(code, errs, e)
	}
}

func TestAServiceThatIsDownIsNotWaitedFor(t *testing.T) {
	start := time.Now()
	if code, _, _, errs := command(t, "", "drain"); code != 1 || !strings.Contains(errs, "nothing to wait for") {
		t.Error(code, errs)
	}
	// the start failed: systemd says which process it was
	gone := exec.CommandContext(context.Background(), "true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MAINPID", strconv.Itoa(gone.Process.Pid))
	if code, _, _, errs := command(t, "", "confirm"); code != 1 || !strings.Contains(errs, "does not answer") {
		t.Error(code, errs)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("it took %v", took)
	}
}

// A standby holds copies of the calls of the other node: nobody is cut when it restarts, so it waits for nobody.
func TestAStandbyDoesNotWait(t *testing.T) {
	for role, code := range map[string]int{"standby": 0, "active": 1} { // nothing answers here: only who wants to wait notices
		file := filepath.Join(t.TempDir(), "status.json")
		b, err := json.Marshal(map[string]any{"time": time.Now(), "conditions": []string{}, "role": role, "term": 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, _, _, errs := command(t, "", "drain", "-ha-status", file); got != code {
			t.Errorf("%s: exit %d %s", role, got, errs)
		}
	}
}

func TestTheUsage(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{nil, {"other"}, {"restore", "x"}, {"restore", "-nothing"}} {
		if code := run(t.Context(), args, &out, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestTheUnitsKeepTheCalls(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", name)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return "\n" + string(b)
	}
	folder := []string{"\nRuntimeDirectory=" + strings.TrimPrefix(keepcalls.StateDir, "/run/") + "\n", "\nRuntimeDirectoryMode=0700\n", "\nRuntimeDirectoryPreserve=yes\n"}
	service, watch := read("sbc/osbc-hardening.conf"), read("sbc/osbc-keepcalls.service")
	// none of them with more rights than the service ("+"), and none keeps it from starting or stopping ("-")
	for _, want := range append(folder, "\nExecStartPre=-/usr/sbin/osbc-keepcalls restore\n", "\nExecStartPost=-/usr/sbin/osbc-keepcalls confirm\n", "\nExecStop=-/usr/sbin/osbc-keepcalls drain\n", "\nExecStopPost=-/usr/sbin/osbc-keepcalls ended\n", "\nTimeoutStopSec=165\n") {
		if !strings.Contains(service, want) {
			t.Errorf("the drop-in of the signalling service lacks %q", strings.TrimSpace(want))
		}
	}
	if keepcalls.LongestWait > 155*time.Second {
		t.Error("the unit ends the wait before it is over")
	}
	for _, want := range append(folder, "\nUser=kamailio\n", "\nExecStart=/usr/sbin/osbc-keepcalls watch\n", "\nCapabilityBoundingSet=\n", "\nNoNewPrivileges=yes\n", "\nIPAddressDeny=any\nIPAddressAllow=localhost\n", "\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n",
		"\nProtectSystem=strict\n", "\nReadWritePaths=/run/kamailio\n", "\nLimitCORE=0\n") {
		if !strings.Contains(watch, want) {
			t.Errorf("osbc-keepcalls.service lacks %q", strings.TrimSpace(want))
		}
	}
	// an instance has no folder of its own: two of them would take each other's calls
	if strings.Contains(read("sbc/osbc-hardening-instance.conf"), "keepcalls") {
		t.Error("the instance unit uses the folder of the main service")
	}
	if !strings.Contains(read("osbc/units-enabled"), "\nosbc-keepcalls.service\n") {
		t.Error("the copy is not enabled")
	}
	image, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"./cmd/osbc-keepcalls", "/usr/sbin/osbc-keepcalls", "osbc-keepcalls.service"} {
		if !strings.Contains(image, want) {
			t.Errorf("the image lacks %s", want)
		}
	}
}

// The signalling service waits for a relay that is on its way, and never long: nobody reaches 911 meanwhile.
func TestTheWaitForTheRelayHasAnEnd(t *testing.T) {
	was := relayUnit
	t.Cleanup(func() { relayUnit = was })
	const loaded = "LoadState=loaded\n"
	up, starting := loaded+"ActiveState=active\nSubState=running\n", loaded+"ActiveState=activating\nSubState=start\nJob=7\n"
	again := loaded + "ActiveState=activating\nSubState=auto-restart\n"
	for name, c := range map[string]struct {
		says []string // one a second; the last one stays
		fail bool
		wait time.Duration // at most
		is   relayIs
	}{
		"it runs":                       {[]string{up}, false, 0, relayRuns},
		"its restart has not begun yet": {[]string{up + "Job=7\n", starting, up}, false, 2 * time.Second, relayRuns},
		"it starts":                     {[]string{starting, starting, starting, up}, false, 3 * time.Second, relayRuns},
		"it hangs at its start":         {[]string{starting}, false, 15 * time.Second, relayComes},
		"it hangs at its stop":          {[]string{loaded + "ActiveState=deactivating\nSubState=stop-sigterm\nJob=7\n"}, false, 15 * time.Second, relayComes},
		"it has failed":                 {[]string{loaded + "ActiveState=failed\nSubState=failed\n"}, false, 0, relayGone},
		"nobody starts it":              {[]string{loaded + "ActiveState=inactive\nSubState=dead\n"}, false, 0, relayGone},
		"it fails again and again":      {[]string{again, again, again, starting, again}, false, 7 * time.Second, relayFailed},
		"it crashed and is back":        {[]string{again, again, again, starting, up}, false, 4 * time.Second, relayRuns},
		"systemd does not know it":      {[]string{"LoadState=not-found\nActiveState=inactive\n"}, false, 0, relayRuns},
		"systemd does not answer":       {[]string{""}, true, 0, relayRuns},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				relayUnit = func(context.Context) (string, error) {
					if c.fail {
						return "", os.ErrPermission
					}
					return c.says[min(int(time.Since(start)/time.Second), len(c.says)-1)], nil
				}
				is := waitForRelay(t.Context())
				if took := time.Since(start); is != c.is || took > c.wait+400*time.Millisecond || c.wait > 0 && took < c.wait-time.Second {
					t.Errorf("%v after %v", is, took)
				}
			})
		})
	}
	if all := relayWait + 3*relayAnswer; all > 20*time.Second {
		t.Errorf("a start may wait %v for the relay", all)
	}
}

// Processes of the service may still answer when its main one was killed: that is no end somebody asked for.
func TestAKilledServiceWasNotAskedToEnd(t *testing.T) {
	gone := exec.CommandContext(context.Background(), "true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	for pid, want := range map[int]bool{gone.Process.Pid: false, os.Getpid(): true} {
		t.Setenv("MAINPID", strconv.Itoa(pid))
		st := &keepcalls.Store{Dir: t.TempDir(), Now: time.Now, Up: uptime}
		o := options{stdout: io.Discard, stderr: io.Discard, haStatus: filepath.Join(t.TempDir(), "none")}
		_ = o.drain(t.Context(), st, func(method string, _ ...any) ([]any, error) {
			if method == "dlg.stats_active" {
				return nil, nil
			}
			return nil, os.ErrInvalid
		})
		if _, err := os.Stat(filepath.Join(st.Dir, "asked")); (err == nil) != want {
			t.Errorf("asked: %v, want %v", err == nil, want)
		}
	}
}

// A wait ends when the other node has the role, and not for the moment after a crash of the HA service in which nobody has it.
func TestTheWaitLooksAtTheRole(t *testing.T) {
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	heard := func(role, peer string) ha.NodeStatus {
		return ha.NodeStatus{Role: role, Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: peer}}}
	}
	var w roleWatch
	for i, c := range []struct {
		at   time.Duration
		n    ha.NodeStatus
		gone bool
	}{
		{0, ha.NodeStatus{}, false}, // no pair
		{0, heard("active", "standby"), false},
		{1 * time.Second, heard("standby", "standby"), false},
		{8 * time.Second, heard("standby", "unknown"), false},
		{9 * time.Second, heard("active", "standby"), false}, // back in the role
		{12 * time.Second, heard("standby", "standby"), false},
		{21 * time.Second, heard("standby", "standby"), false},
		{22 * time.Second, ha.NodeStatus{Role: "standby"}, true}, // the last word of a service that was stopped
		{23 * time.Second, heard("standby", "active"), true},
	} {
		if got := w.gone(c.n, at.Add(c.at)); got != c.gone {
			t.Errorf("%d: %v", i, got)
		}
	}
	if w = (roleWatch{}); !w.gone(heard("standby", "active"), at) {
		t.Error("the other node has the role")
	}
}

// fakeRelay answers on the control port as the media relay does, with the sessions it holds; a silent one takes the command and says nothing.
type fakeRelay struct {
	mu     sync.Mutex
	holds  []string
	silent bool
	asked  int
}

func (f *fakeRelay) listen(t *testing.T) string {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return l.Addr().String()
}

func (f *fakeRelay) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	for br := bufio.NewReader(c); ; {
		size, err := br.ReadString(':')
		n, _ := strconv.Atoi(strings.TrimSuffix(size, ":"))
		b := make([]byte, n)
		if _, rerr := io.ReadFull(br, b); err != nil || rerr != nil {
			return
		}
		cookie, cmd, _ := strings.Cut(string(b), " ")
		f.mu.Lock()
		f.asked++
		answer := "d10:statisticsd15:totalstatisticsd6:uptimei360000eee6:result2:oke"
		if strings.Contains(cmd, "4:list") {
			answer = "d5:callsl"
			for _, id := range f.holds {
				answer += strconv.Itoa(len(id)) + ":" + id
			}
			answer += "e6:result2:oke"
		}
		silent := f.silent
		f.mu.Unlock()
		if !silent {
			_, _ = io.WriteString(c, size+cookie+" "+answer)
		}
	}
}

// aRestart is a service that was killed with two calls up and has started again, as confirm and watch find it.
type aRestart struct {
	options
	st    *keepcalls.Store
	relay fakeRelay
	mu    sync.Mutex
	says  string // systemd, of the relay
	ended []int
	asked []string // of the service
}

const (
	relayUp   = "LoadState=loaded\nActiveState=active\nSubState=running\n"
	relayDown = "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
	relaySoon = "LoadState=loaded\nActiveState=activating\nSubState=start\nJob=7\n"
)

func (r *aRestart) say(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.says = s
}

func (r *aRestart) result(t *testing.T) (out keepcalls.Result) {
	t.Helper()
	if err := keepcalls.ReadJSON(r.options.result, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// restarted makes one. held is what the relay said when it started.
func restarted(t *testing.T, held []string, herr error) *aRestart {
	was := relayUnit
	t.Cleanup(func() { relayUnit = was })
	r := &aRestart{says: relayUp}
	relayUnit = func(context.Context) (string, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.says, nil
	}
	dir := t.TempDir()
	r.options = options{dir: dir, script: filepath.Join(t.TempDir(), "cfg"), stdout: io.Discard, stderr: io.Discard}
	r.options.result, r.now = filepath.Join(dir, "../result.json"), filepath.Join(dir, "../now.json")
	plan := keepcalls.Plan{Licensed: "licensed", Relay: r.relay.listen(t)}
	if err := os.WriteFile(r.script, []byte(plan.Line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "copy"), []byte(calls), 0o600); err != nil {
		t.Fatal(err)
	}
	// it started ten seconds ago, so that nothing waits for the sessions of calls that have just ended
	r.st = &keepcalls.Store{Dir: dir, Now: time.Now, Up: func() time.Duration { return uptime() - 10*time.Second }}
	r.st.Sessions = func(context.Context) ([]string, error) { return held, herr }
	res, err := r.st.Restore(t.Context(), plan, false)
	if err == nil {
		err = keepcalls.WriteJSON(r.options.result, res)
	}
	if err != nil || res.Calls+res.LeftOut != 2 {
		t.Fatalf("%+v, %v", res, err)
	}
	r.st.Up = uptime
	return r
}

const calls = `{"h_entry":3472,"h_id":11,"call_id":"kstay@probe","from_uri":"sip:a@x","to_uri":"sip:b@x","state":4,"start_ts":1798084336,"timeout":1998127537,"caller":{"tag":"fa","contact":"sip:a@192.0.2.1","cseq":"1","route_set":"","socket":"udp:192.0.2.9:5060"},"callee":{"tag":"tb","contact":"sip:b@192.0.2.2","cseq":"0","route_set":"","socket":"udp:192.0.2.9:5060"},"variables":{"media":"1","answered":"1","trunk_id":"a","caller_ip":"192.0.2.1","to_caller":"sip:192.0.2.1:5060","to_trunk":"sip:192.0.2.2:5060","init_cseq":"1","ckey":"k1"}}
{"h_entry":3177,"h_id":22,"call_id":"ktbye@probe","from_uri":"sip:a@x","to_uri":"sip:b@x","state":4,"start_ts":1798084336,"timeout":1998127537,"caller":{"tag":"fc","contact":"sip:a@192.0.2.1","cseq":"1","route_set":"","socket":"udp:192.0.2.9:5060"},"callee":{"tag":"td","contact":"sip:b@192.0.2.2","cseq":"0","route_set":"","socket":"udp:192.0.2.9:5060"},"variables":{"media":"1","answered":"1","trunk_id":"a","caller_ip":"192.0.2.1","to_caller":"sip:192.0.2.1:5060","to_trunk":"sip:192.0.2.2:5060","init_cseq":"1","ckey":"k2"}}
`

func (r *aRestart) rpc() binrpc.RPC {
	return func(method string, args ...any) ([]any, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.asked = append(r.asked, strings.TrimSpace(fmt.Sprintln(append([]any{method}, args...)...)))
		switch method {
		case "dlg.dump_file":
			f, err := os.OpenFile(args[0].(string), os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return nil, err
			}
			for i, l := range strings.SplitAfter(calls, "\n")[:2] {
				if !slices.Contains(r.ended, []int{3472, 3177}[i]) {
					_, _ = io.WriteString(f, l)
				}
			}
			return nil, f.Close()
		case "dlg.end_dlg":
			r.ended = append(r.ended, args[0].(int))
		}
		return nil, nil
	}
}

func (r *aRestart) byes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ended)
}

// What confirm finds out goes into the result. A call that has no audio goes on: only one that is known to have ended gets the BYE that frees it.
func TestConfirmSettlesTheCalls(t *testing.T) {
	both := []string{"kstay@probe", "ktbye@probe"}
	for name, c := range map[string]struct {
		held []string // at the start
		herr error
		says string // at the confirmation, with what the relay holds then
		hold []string
		want keepcalls.Result // its numbers
		byes int
	}{
		"both go on":                       {both, nil, relayUp, both, keepcalls.Result{Calls: 2}, 0},
		"one had just ended":               {both, nil, relayUp, both[:1], keepcalls.Result{Calls: 1, Ended: 1}, 1},
		"the relay has gone meanwhile":     {both, nil, relayDown, both, keepcalls.Result{Calls: 2, Silent: 2}, 0},
		"the relay was gone, and still is": {nil, keepcalls.ErrRelayGone, relayDown, both, keepcalls.Result{Calls: 2, Silent: 2}, 0},
		"the relay came late":              {nil, keepcalls.ErrRelayComing, relayUp, both, keepcalls.Result{Calls: 2}, 0},
		"and holds one of them":            {nil, keepcalls.ErrRelayComing, relayUp, both[1:], keepcalls.Result{Calls: 2, Silent: 1}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := restarted(t, c.held, c.herr)
			r.say(c.says)
			r.relay.holds = c.hold
			err := r.confirm(t.Context(), r.st, r.rpc())
			got := r.result(t)
			if err != nil || got.Calls != c.want.Calls || got.LeftOut != c.want.LeftOut || got.Silent != c.want.Silent || got.Ended != c.want.Ended || (got.Problem != "") != (c.want.LeftOut > 0) || r.byes() != c.byes {
				t.Errorf("%+v, %d BYEs, %v", got, r.byes(), err)
			}
		})
	}
}

// A relay that comes while confirm asks is taken at once; one that comes later is taken by watch.
func TestARelayThatComesLateSparesTheCalls(t *testing.T) {
	both := []string{"kstay@probe", "ktbye@probe"}
	r := restarted(t, nil, keepcalls.ErrRelayComing)
	r.say(relaySoon)
	r.relay.holds = both
	time.AfterFunc(1500*time.Millisecond, func() { r.say(relayUp) })
	if err := r.confirm(t.Context(), r.st, r.rpc()); err != nil || r.byes() != 0 || r.result(t).Calls != 2 || r.result(t).Silent != 0 {
		t.Errorf("%v, %d BYEs, %+v", err, r.byes(), r.result(t))
	}
	for name, c := range map[string]struct {
		holds  []string
		says   string
		silent bool // it runs, and does not answer: that takes its time, and must not make the copies seldom
	}{"it holds them": {both, relayUp, false}, "it does not": {nil, relayUp, false}, "it has failed": {both, relayDown, false}, "it did not answer": {both, relayUp, true}} {
		t.Run(name, func(t *testing.T) {
			r := restarted(t, nil, keepcalls.ErrRelayComing)
			r.relay.holds = c.holds
			if r.relay.silent = c.silent; !c.silent {
				r.say(relaySoon)
			}
			ctx, stop := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			wg.Go(func() { r.watch(ctx, r.st, r.rpc()) })
			time.Sleep(time.Second)
			r.say(c.says)
			r.relay.mu.Lock()
			r.relay.silent = false
			r.relay.mu.Unlock()
			spared := len(c.holds) > 0 && c.says == relayUp
			wait := 3 * time.Second // nothing is to change: long enough for the watch to have asked
			if spared {
				wait = 15 * time.Second
			}
			for end := time.Now().Add(wait); time.Now().Before(end) && (!spared || r.result(t).Silent != 0); {
				time.Sleep(50 * time.Millisecond)
			}
			stop()
			wg.Wait()
			if got := r.result(t); got.Calls != 2 || (got.Silent == 0) != spared || r.byes() != 0 {
				t.Errorf("%+v, %d BYEs", got, r.byes())
			}
		})
	}
}

// Each answer of the relay has 2 seconds: with the wait before it that is the time in which nobody reaches 911.
func TestASilentRelayDoesNotHoldTheStart(t *testing.T) {
	var f fakeRelay
	f.silent = true
	st := &keepcalls.Store{}
	defer sessions(st, keepcalls.Plan{Relay: f.listen(t)}, func() relayIs { return relayRuns })()
	start := time.Now()
	if _, err := st.Sessions(t.Context()); err == nil {
		t.Error("there was no answer")
	}
	if took := time.Since(start); took < time.Second || took > 3*time.Second {
		t.Errorf("one answer had %v", took)
	}
	if relayWait+3*relayAnswer > 20*time.Second || settleWait > 15*time.Second {
		t.Error("the waits are too long for the start of the service")
	}
}

// restore waits for the relay only when there is a call with audio, and once.
func TestAStartWithoutCallsDoesNotAskForTheRelay(t *testing.T) {
	was := relayUnit
	t.Cleanup(func() { relayUnit = was })
	asked := 0
	relayUnit = func(context.Context) (string, error) { asked++; return relaySoon, nil }
	var f fakeRelay
	if code, _, _, errs := command(t, keepcalls.Plan{Licensed: "licensed", Relay: f.listen(t)}.Line()+"\n", "restore"); code != 0 || errs != "" || asked != 0 || f.asked != 0 {
		t.Errorf("exit %d %s; systemd was asked %d times, the relay %d times", code, errs, asked, f.asked)
	}
}

// What a kill leaves behind: the copy, with the sessions the relay holds marked in it, and the expected transfers as they are.
func TestTheCopyNotesWhatTheRelayHoldsAndTheTransfersAreStored(t *testing.T) {
	r := restarted(t, []string{"kstay@probe", "ktbye@probe"}, nil)
	r.relay.holds = []string{"kstay@probe"}
	plan, err := keepcalls.ReadPlan(string(must(os.ReadFile(r.script))))
	if err != nil {
		t.Fatal(err)
	}
	plan.Refer = true
	if err := os.WriteFile(r.script, []byte(plan.Line()+"\n"), 0o600); err != nil { //nolint:gosec // the test's own file
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { r.watch(ctx, r.st, r.rpc()) })
	marked := func() bool {
		b, _ := os.ReadFile(filepath.Join(r.dir, "copy"))
		return strings.Contains(string(b), "#held 3472:11;") && !strings.Contains(string(b), "#held 3177:22;")
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && !marked(); {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	stop()
	wg.Wait()
	if !marked() {
		t.Error("the copy does not say what the relay holds")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// the service is asked for the entries and never to write its text tables: that would write the emptied tables of the calls too
	if !slices.Contains(r.asked, "htable.dump xfer") || slices.ContainsFunc(r.asked, func(s string) bool { return strings.HasPrefix(s, "db_text.") || strings.HasPrefix(s, "htable.store") }) {
		t.Errorf("%q", r.asked)
	}
	if _, err := os.Stat(filepath.Join(r.dir, keepcalls.ExpectTable)); err != nil {
		t.Error(err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
