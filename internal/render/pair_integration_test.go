// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// startPair starts two SBCs that are the nodes of a pair: each is configured with the other's address as the peer on the HA link. The fixture's addresses of the
// HA link and the virtual address are replaced by the containers' own after the rendering, since a container has one address.
func startPair(t *testing.T) (a, b *sbc) {
	t.Helper()
	return startPairWith(t, nil)
}

// startPairWith is startPair with a change to the configuration of both nodes.
func startPairWith(t *testing.T, mutate func(*config.Config), features ...license.Feature) (a, b *sbc) {
	t.Helper()
	return startPairEdited(t, mutate, nil, features...)
}

// startPairEdited is startPairWith with a change to the generated files of the node id (1 or 2).
func startPairEdited(t *testing.T, mutate func(*config.Config), edit func(id int, f Files), features ...license.Feature) (a, b *sbc) {
	t.Helper()
	a, b = newSBC(t), newSBC(t)
	e := license.Free()
	e.Features = append(e.Features, license.FeatureHA, license.FeatureNENA)
	e.Features = append(e.Features, features...)
	a.ent, b.ent = &e, &e
	node := func(self, other *sbc, id int) {
		hc, _ := haPairConfig()
		hc.HA.NodeID = id
		local, peer := "172.16.0.1", "172.16.0.2"
		if id == 2 {
			local, peer = peer, local
		}
		hc.HA.Link = config.HAPath{Local: local, Peer: peer}
		for i := range hc.Interfaces {
			if hc.Interfaces[i].Role == "ha" {
				hc.Interfaces[i].Addresses = []string{local + "/30"}
			}
		}
		self.boot(func(c *config.Config) {
			trunks, routes := c.Trunks, c.Routes
			*c = hc
			c.Trunks, c.Routes = trunks, routes
			if mutate != nil {
				mutate(c)
			}
		}, func(f Files) {
			if edit != nil {
				edit(id, f)
			}
			for name, text := range f {
				text = strings.ReplaceAll(text, local, self.ip)
				text = strings.ReplaceAll(text, peer, other.ip)
				text = strings.ReplaceAll(text, "192.0.2.20", self.ip) // the virtual address of the fixture
				// ... and as the pattern that finds this SBC's own Record-Route lines has it (topologyOurs)
				f[name] = strings.ReplaceAll(text, "192[.]0[.]2[.]20", strings.ReplaceAll(self.ip, ".", "[.]"))
			}
		}, func(string, string) {
			// the name of a trunk that both nodes know: the probe of the first node
			if out, err := self.exec("sh", "-c", "echo '"+a.ip+" carrier.test' >> /etc/hosts"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
	// both addresses are known before either node is configured
	node(a, b, 1)
	node(b, a, 2)
	return a, b
}

// wait polls until what returns true, for up to d.
func wait(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(200 * time.Millisecond) {
		if ok() {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

// A call set up through one node of a pair is held by the other as well, in the same state and with its call slot, and ends there when the call ends.
func TestACallThroughOneNodeIsHeldByTheOtherToo(t *testing.T) {
	a, b := startPair(t)
	wait(t, 30*time.Second, "the nodes see each other", func() bool {
		return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
	})
	result := a.probeAsync("hold-call")
	a.waitFor("established", 20*time.Second)
	wait(t, 10*time.Second, "the other node holds the confirmed dialog and the call slot", func() bool {
		st := b.dialogStates()
		return len(st) == 1 && st[0] == "4" && b.callSlots() == 1
	})
	// the node that takes over counts the call against the license's number as the node that admitted it does
	for name, n := range map[string]*sbc{"admitting": a, "other": b} {
		if got := strings.TrimSpace(n.kamcmd("dlg.profile_get_size", "licensed")); got != "1" {
			t.Errorf("the %s node counts %q calls, want 1", name, got)
		}
	}
	a.signal("continue")
	if got := result(); got != "OK" {
		t.Fatalf("the call did not end: %s", got)
	}
	wait(t, 10*time.Second, "the call is gone from both nodes", func() bool {
		for _, n := range []*sbc{a, b} {
			for _, st := range n.dialogStates() {
				if st != "5" {
					return false
				}
			}
			if n.callSlots() != 0 {
				return false
			}
		}
		return true
	})
}

// The node that takes over has the addresses of the trunks' names before it does: its own resolver runs while it is the standby. A call that already runs has its
// trunk's address in the dialog, not the name.
func TestTheOtherNodeKnowsTheAddressesOfTheNames(t *testing.T) {
	const name = "trunk.example.com"
	a, b := startPairWith(t, func(c *config.Config) { c.Trunks[0].Host = name })
	at := a.ip // where the probe plays the trunk
	for _, n := range []*sbc{a, b} {
		n.hosts(at + " " + name)
		wait(t, 80*time.Second, "the name has its address", func() bool { return strings.Contains(n.kamcmd("htable.dump", "dnsname"), at) })
	}
	wait(t, 30*time.Second, "the nodes see each other", func() bool {
		return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
	})
	result := a.probeAsync("hold-call")
	a.waitFor("established", 20*time.Second)
	wait(t, 10*time.Second, "the other node has the address of the running call", func() bool {
		return strings.Contains(b.kamcmd("dlg.list"), "to_trunk: sip:"+at+":")
	})
	if e := b.dnsState().Names[name]; e == nil || e.Use.String() != at {
		t.Errorf("the file of the other node: %+v", e)
	}
	a.signal("continue")
	if got := result(); got != "OK" {
		t.Fatalf("the call did not end: %s", got)
	}
}

// Every update of a dialog reaches the other node in an order it can use: a state that is applied before the dialog it belongs to is
// lost ("dialog not found"), and the node that takes over would not have the call as it is.
func TestTheOtherNodeAppliesEveryUpdateOfManyCalls(t *testing.T) {
	a, b := startPair(t)
	wait(t, 30*time.Second, "the nodes see each other", func() bool {
		return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
	})
	if got := a.probeAsyncFor(3*time.Minute, "many-calls")(); got != "OK" {
		t.Fatalf("the calls: %s", got)
	}
	time.Sleep(2 * time.Second)                                   // the last copies
	log, err := os.ReadFile(filepath.Join(b.dir, "kamailio.log")) //nolint:gosec // a directory this test created
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), "dlg_dmq_handle_msg(): dialog ["); n != 0 {
		t.Errorf("the other node lost %d updates of dialogs", n)
	}
	if n := b.callSlots(); n != 0 {
		t.Errorf("%d call slots are left on the other node", n)
	}
}

// ask sends one datagram from the container to its own address and reports whether anything came back within two seconds.
func (s *sbc) ask(t *testing.T, port int, datagram string) bool {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "ask.txt"), []byte(datagram), 0o644); err != nil { //nolint:gosec // fixture read by a container
		t.Fatal(err)
	}
	out, _ := s.exec("bash", "-c", fmt.Sprintf("exec 3<>/dev/udp/%s/%d; cat /work/ask.txt >&3; timeout 2 head -c 12 <&3", s.ip, port))
	return strings.Contains(out, "SIP/2.0")
}

// The replication listener hears nothing but the peer's KDMQ, and the service listener takes no KDMQ: the other source, the other method and the other port get
// no answer at all, while a plain OPTIONS to the service port is answered (the control).
func TestTheReplicationListenerAnswersNoOneButThePeerAndTheServiceListenerTakesNoKDMQ(t *testing.T) {
	a, _ := startPair(t)
	req := func(method, uri string) string {
		return method + " " + uri + " SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.9:5060;rport;branch=z9hG4bK" + method + "\r\nMax-Forwards: 70\r\nFrom: <sip:x@203.0.113.9>;tag=1\r\nTo: <sip:911@" + a.ip +
			">\r\nCall-ID: " + method + "@x\r\nCSeq: 1 " + method + "\r\nContent-Length: 0\r\n\r\n"
	}
	if !a.ask(t, 5060, req("OPTIONS", "sip:"+a.ip)) {
		t.Fatal("the control: the service port does not answer an OPTIONS")
	}
	if a.ask(t, 5060, req("KDMQ", "sip:dmq@"+a.ip+":5060")) {
		t.Error("the service port answered a KDMQ")
	}
	if a.ask(t, 5090, req("OPTIONS", "sip:"+a.ip+":5090")) {
		t.Error("the replication port answered an OPTIONS")
	}
	if a.ask(t, 5090, req("KDMQ", "sip:dmq@"+a.ip+":5090")) {
		t.Error("the replication port answered a KDMQ from a source that is not the peer")
	}
}

// The worker that takes the peer's messages must be asleep on a timer (Kamailio's short sleep is a select with a timeout), never waiting for a lock that another process would release
// (see TestTheReplicationWorkersOfAPairDoNotSleepOnALock).
func TestTheReplicationWorkersWaitOnATimer(t *testing.T) {
	a, b := startPair(t)
	for _, n := range []*sbc{a, b} {
		out, err := n.exec("sh", "-c", `kamcmd core.psx | tr '\n' ' ' | sed 's/{/\n/g' | grep 'DMQ WORKER' | sed 's/.*PID: \([0-9]*\).*/\1/' | while read p; do for i in 1 2 3 4 5; do cat /proc/$p/wchan; echo; done; echo END; done`)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		// A worker that sleeps on its lock is never seen in a select; one that polls may now and then be seen waiting for the lock of
		// its queue, which it takes and releases itself.
		workers := strings.Split(strings.TrimSpace(out), "END")
		if len(workers) != 2 || !sleepsInASelect(workers[0]) { // one worker, and what follows its END
			t.Errorf("the one DMQ worker waits in:\n%s", out)
		}
	}
}

// sleepsInASelect says whether a worker's wait channel shows the select or poll with a timeout. The kernel names the leaf of that sleep differently by version:
// do_select (6.x) or poll_schedule_timeout (the 5.14 kernel of Rocky 9). A lock or a futex wait is neither.
func sleepsInASelect(wchans string) bool {
	return strings.Contains(wchans, "do_select") || strings.Contains(wchans, "poll_schedule_timeout")
}

// With the topology hidden, the contact each side gave is held by the other node of a pair too: the node that takes a call over can put the real Request-URI on
// the requests of the dialog. The table is copied the way the calls are.
func TestTheContactsOfACallThroughOneNodeAreHeldByTheOtherToo(t *testing.T) {
	a, b := startPairWith(t, topologyOn)
	wait(t, 30*time.Second, "the nodes see each other", func() bool {
		return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
	})
	result := a.probeAsync("hold-call")
	a.waitFor("established", 20*time.Second)
	wait(t, 10*time.Second, "the other node holds both contacts", func() bool {
		dump := b.kamcmd("htable.dump", "topo")
		return strings.Count(dump, "name:") == 2 && strings.Contains(dump, "sip:caller@") && strings.Contains(dump, "sip:trunk@")
	})
	if dump := a.kamcmd("htable.dump", "topo"); strings.Count(dump, "name:") != 2 {
		t.Errorf("the admitting node holds %d contacts, want 2:\n%s", strings.Count(dump, "name:"), dump)
	}
	a.signal("continue")
	if got := result(); got != "OK" {
		t.Fatalf("the call did not end: %s", got)
	}
}
