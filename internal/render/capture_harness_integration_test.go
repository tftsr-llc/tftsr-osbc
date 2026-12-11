// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The SBC of every integration test sends a copy of its signalling to the lab capture receiver (docs/CAPTURE.md, "The integration suite"):
//
//   - the feed is HEP 3 over TCP to labCaptureDefault, headers only, SIP and RTCP, capped at labCapturePPS messages a second, with an agent id that names the
//     run of the suite (itCaptureID), so that its traces can be found;
//   - before a run the address is tried with a TCP connect of three seconds, made from a container of the image (the path the SBC's own copies take, not the
//     host's, which may differ from it); when it does not answer (anyone running the suite away from the lab) the feed is left
//     out, with one line in the log, and no test fails for it: synthetic traffic never goes to an address that is not the lab receiver;
//   - OSBC_IT_CAPTURE=off leaves it out, and OSBC_IT_CAPTURE=host:port sends it there instead (after the same probe);
//   - the tests of load and floods leave it out (sbc.noLabCapture), and the tests of the feed itself ask for it explicitly or not at all (they set their own
//     feeds, and the lab feed is added beside them);
//   - nothing in the suite removes the feed from a receiver: only containers are throw-away.
const (
	// labCaptureDefault is the address of the lab's capture receiver (Homer). 172.0.0.0/16 is the lab's own network, and also publicly routable address space: this
	// address is used by the lab and by nothing else, which is why a run away from the lab must not send to it (the probe below, and OSBC_IT_CAPTURE=off).
	labCaptureDefault = "172.0.0.93:9060"
	labCapturePPS     = 20
	labCaptureName    = "lab"
)

// itCaptureID is the agent id of the run: the seconds since 2020, so that it grows from run to run and fits the 31 bits an id may have.
var itCaptureID = int(time.Now().Unix()-1577836800) & 0x7fffffff

var (
	labProbeOnce sync.Once
	labProbeOK   bool
	labProbeAddr string
)

// labCaptureTarget is where the lab feed goes, or "" for nowhere.
func labCaptureTarget() string {
	switch v := os.Getenv("OSBC_IT_CAPTURE"); v {
	case "":
		return labCaptureDefault
	case "off":
		return ""
	default:
		return v
	}
}

// labCaptureReachable tries the address once per run: a TCP connect within three seconds, made from a container of the SBC image on the default network, which is
// the path the copies of the SBC take.
func labCaptureReachable(addr string) bool {
	labProbeOnce.Do(func() {
		labProbeAddr = addr
		host, port, err := net.SplitHostPort(addr)
		if err != nil || !regexp.MustCompile(`^[A-Za-z0-9.:-]+$`).MatchString(host) || !regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(port) { // it goes into a shell command
			return
		}
		out, err := run(30*time.Second, "", nil, "docker", "run", "--rm", "--entrypoint", "bash", image, "-c", "timeout 3 bash -c 'exec 3<>/dev/tcp/"+host+"/"+port+"' && echo reachable")
		labProbeOK = err == nil && strings.Contains(out, "reachable")
	})
	return labProbeOK && labProbeAddr == addr
}

// addLabCapture adds the lab feed to c when the lab receiver answers (reachable is the probe) and the configuration can take it. It never fails a test.
func addLabCapture(t *testing.T, c *config.Config, reachable func(string) bool) {
	t.Helper()
	addr := labCaptureTarget()
	if addr == "" || !reachable(addr) {
		logLabOnce(t, "capture: the lab receiver is not used (off, or "+addr+" does not answer): no copy of this run is sent")
		return
	}
	trial := *c
	feeds := []config.CaptureFeed{}
	if trial.Capture != nil {
		feeds = append(feeds, trial.Capture.Feeds...)
	}
	feeds = append(feeds, config.CaptureFeed{Name: labCaptureName, Type: config.CaptureTypeHEP, Address: addr, Transport: config.CaptureTCP, InsecurePlaintext: true,
		SIP: true, RTCP: true, CaptureID: itCaptureID, MaxPPS: labCapturePPS})
	trial.Capture = &config.Capture{Feeds: feeds}
	if err := trial.Validate(); err != nil {
		logLabOnce(t, "capture: this configuration cannot take the lab feed, which is left out: "+err.Error())
		return
	}
	*c = trial
}

var labLogOnce sync.Once

func logLabOnce(t *testing.T, msg string) {
	labLogOnce.Do(func() { t.Log(msg) })
}

func TestTheHarnessAddsTheLabFeedOnlyWhenTheProbeSucceeds(t *testing.T) {
	t.Setenv("OSBC_IT_CAPTURE", "")
	yes, no := func(string) bool { return true }, func(string) bool { return false }
	c := base()
	addLabCapture(t, &c, no)
	if c.Capture != nil {
		t.Fatalf("a lab feed with no answer from the lab: %+v", c.Capture)
	}
	addLabCapture(t, &c, yes)
	if c.Capture == nil || len(c.Capture.Feeds) != 1 {
		t.Fatalf("no lab feed with an answer: %+v", c.Capture)
	}
	f := c.Capture.Feeds[0]
	if f.Address != labCaptureDefault || f.EffectiveTransport() != config.CaptureTCP || f.IncludeBodies || !f.SIP || !f.RTCP || f.CaptureID != itCaptureID || f.MaxPPS != labCapturePPS || !f.InsecurePlaintext {
		t.Errorf("%+v", f)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("the harness configuration is invalid: %v", err)
	}
	// the feed of a test stays, with the lab feed beside it
	d := base()
	d.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "asserting", Type: config.CaptureTypeHEP, Address: "192.0.2.50:9060", Transport: config.CaptureUDP, InsecurePlaintext: true, SIP: true, CaptureID: itCaptureID}}}
	addLabCapture(t, &d, yes)
	if len(d.Capture.Feeds) != 2 || d.Capture.Feeds[0].Name != "asserting" {
		t.Errorf("%+v", d.Capture)
	}
}

func TestTheHarnessLabFeedFollowsTheEnvironment(t *testing.T) {
	yes := func(string) bool { return true }
	t.Setenv("OSBC_IT_CAPTURE", "off")
	c := base()
	addLabCapture(t, &c, yes)
	if c.Capture != nil {
		t.Error("a feed with OSBC_IT_CAPTURE=off")
	}
	t.Setenv("OSBC_IT_CAPTURE", "198.51.100.9:9999")
	addLabCapture(t, &c, yes)
	if c.Capture == nil || c.Capture.Feeds[0].Address != "198.51.100.9:9999" {
		t.Errorf("%+v", c.Capture)
	}
}

// A configuration that cannot take the feed is left as it was, and the test goes on.
func TestTheHarnessLeavesOutALabFeedAConfigurationCannotTake(t *testing.T) {
	t.Setenv("OSBC_IT_CAPTURE", "")
	c := base()
	c.Listen.TCPPort = 0 // a tcp feed is sent from a TCP listener
	addLabCapture(t, &c, func(string) bool { return true })
	if c.Capture != nil {
		t.Errorf("%+v", c.Capture)
	}
	if strings.Contains(labCaptureDefault, "localhost") {
		t.Error("the default is a name")
	}
}

// With the lab receiver in reach, the SBC of a test hands its copies to it: nothing is asserted of what the receiver does with them (that is read in its own
// interface, by the agent id of the run), only that the feed carried them and was never found unreachable. The feed is left in place; so are the receiver's data.
func TestTheLabFeedCarriesTheCopiesOfARun(t *testing.T) {
	addr := labCaptureTarget()
	if addr == "" || !labCaptureReachable(addr) {
		t.Skip("the lab capture receiver does not answer (or OSBC_IT_CAPTURE=off): no copy is sent")
	}
	s := startSBC(t, nil)
	if got := s.probe("normal-call"); !strings.HasPrefix(got, "OK") {
		t.Fatalf("%s", got)
	}
	cs := &captureSBC{s}
	for deadline := time.Now().Add(20 * time.Second); cs.stat("cap_"+labCaptureName+"_sent") == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	if cs.stat("cap_"+labCaptureName+"_sent") == 0 || cs.stat("cap_"+labCaptureName+"_down") != 0 {
		t.Errorf("sent %d, down %d", cs.stat("cap_"+labCaptureName+"_sent"), cs.stat("cap_"+labCaptureName+"_down"))
	}
	t.Logf("lab feed counters: sent %d, errors %d, down %d, rate drops %d, queue drops %d", cs.stat("cap_"+labCaptureName+"_sent"), cs.stat("cap_"+labCaptureName+"_errors"), cs.stat("cap_"+labCaptureName+"_down"), cs.stat("cap_"+labCaptureName+"_drop_rate"), cs.stat("cap_"+labCaptureName+"_drop_queue"))
	t.Logf("the copies of this run carry the agent id %d", itCaptureID)
}
