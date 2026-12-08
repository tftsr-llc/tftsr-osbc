// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// udpSent is the number of UDP datagrams every program in the container has sent so far.
func (s *sbc) udpSent() uint64 {
	s.t.Helper()
	out, err := s.exec("cat", "/proc/net/snmp")
	if err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
	var names []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "Udp:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		for i, n := range names {
			if n == "OutDatagrams" && i < len(f) {
				v, err := strconv.ParseUint(f[i], 10, 64)
				if err != nil {
					s.t.Fatal(err)
				}
				return v
			}
		}
	}
	s.t.Fatalf("no OutDatagrams in:\n%s", out)
	return 0
}

// The load generator (test/loadgen), run as built against the real Kamailio and RTPEngine: 50 calls up at once, audio both ways.
func TestLoadGeneratorCarriesCallsWithMediaThroughTheSBC(t *testing.T) {
	s := newSBC(t)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"),
		"go", "build", "-o", filepath.Join(s.dir, "loadgen"), "./test/loadgen"); err != nil {
		t.Fatalf("building loadgen: %v\n%s", err, out)
	}
	s.boot(func(c *config.Config) {
		c.Security.Limits = config.Limits{TrustedInvitePerSec: 5000, GlobalInvitePerSec: 5000}
		c.RTPEngine.MediaAddresses = []string{s.ip}
	}, nil, nil)

	before := s.udpSent()
	// 50 calls started over 2.5 s and held 8 s: all up together
	out, err := s.exec("/work/loadgen", "-sbc", s.ip, "-local", s.ip, "-number", "15551234567",
		"-cps", "20", "-concurrent", "50", "-calls", "50", "-hold", "8s", "-json")
	relayed := s.udpSent() - before
	t.Logf("report:\n%s", out)
	if err != nil {
		t.Errorf("loadgen: %v", err)
	}
	var r struct {
		Attempted      int            `json:"attempted"`
		Answered       int            `json:"answered"`
		Failed         int            `json:"failed"`
		NoACK          int            `json:"answers_never_acknowledged"`
		BYEsFailed     int            `json:"byes_failed"`
		SilentStreams  int            `json:"silent_streams"`
		PeakConcurrent int            `json:"peak_concurrent"`
		Unexpected     map[string]int `json:"unexpected"`
		RTP            struct {
			Sent     uint64 `json:"sent"`
			Received uint64 `json:"received"`
			Foreign  uint64 `json:"foreign"`
		} `json:"rtp"`
	}
	// notes of the generator come before the report in the combined output
	if err := json.Unmarshal([]byte(out[max(strings.Index(out, "{"), 0):]), &r); err != nil {
		t.Fatalf("report: %v", err)
	}
	if r.Attempted != 50 || r.Answered != 50 || r.Failed != 0 || r.NoACK != 0 || r.BYEsFailed != 0 || r.SilentStreams != 0 || r.PeakConcurrent != 50 {
		t.Errorf("want 50 calls up at once, none failed and no one-way audio: %+v", r)
	}
	// 100 streams of 50 packets a second for 8 s
	if r.RTP.Sent < 35000 || r.RTP.Received < r.RTP.Sent*99/100 || r.RTP.Foreign != 0 {
		t.Errorf("audio: %+v", r.RTP)
	}
	// the generator and the SBC share an address here, so check that the audio really crossed the relay: every packet is then sent twice
	if relayed < r.RTP.Sent+r.RTP.Received*9/10 {
		t.Errorf("the container sent %d UDP datagrams for %d audio packets of the generator: the relay did not carry them", relayed, r.RTP.Sent)
	}
	if got := s.callSlots(); got != 0 {
		t.Errorf("%d calls left on the SBC", got)
	}
}
