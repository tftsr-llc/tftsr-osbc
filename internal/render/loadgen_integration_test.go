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

type loadReport struct {
	Attempted      int            `json:"attempted"`
	Answered       int            `json:"answered"`
	Failed         int            `json:"failed"`
	NoACK          int            `json:"answers_never_acknowledged"`
	BYEsFailed     int            `json:"byes_failed"`
	SilentStreams  int            `json:"silent_streams"`
	PeakConcurrent int            `json:"peak_concurrent"`
	Unexpected     map[string]int `json:"unexpected"`
	RTP            struct {
		Sent         uint64 `json:"sent"`
		Received     uint64 `json:"received"`
		Foreign      uint64 `json:"foreign"`
		AuthFailures uint64 `json:"auth_failures"`
	} `json:"rtp"`
	SRTP struct {
		PassedThrough int `json:"calls_keys_passed_through"`
		Rekeyed       int `json:"calls_rekeyed"`
	} `json:"srtp"`
	Generator struct {
		IO string `json:"io"`
	} `json:"generator"`
}

// loadSBC builds the load generator (test/loadgen) into a new SBC and boots it; the generator's trunk gets mediaSecurity.
func loadSBC(t *testing.T, mediaSecurity string) *sbc {
	t.Helper()
	s := newSBC(t)
	s.noLabCapture = true // a load test sends thousands of messages: the lab receiver does not get them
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
		c.Trunks[0].MediaSecurity = mediaSecurity
		c.Security.AllowClearSRTPKeys = true // the generator sends its SRTP over UDP
	}, nil, nil)
	return s
}

// load runs 50 calls, started over 2.5 s and held 8 s so that they are all up together, and checks what every run must show.
func (s *sbc) load(flags ...string) loadReport {
	s.t.Helper()
	out, err := s.exec(append([]string{"/work/loadgen", "-sbc", s.ip, "-local", s.ip, "-number", "15551234567",
		"-cps", "20", "-concurrent", "50", "-calls", "50", "-hold", "8s", "-json"}, flags...)...)
	s.t.Logf("report:\n%s", out)
	if err != nil {
		s.t.Errorf("loadgen: %v", err)
	}
	var r loadReport
	// notes of the generator come before the report in the combined output
	if err := json.Unmarshal([]byte(out[max(strings.Index(out, "\n{")+1, 0):]), &r); err != nil {
		s.t.Fatalf("report: %v", err)
	}
	if r.Attempted != 50 || r.Answered != 50 || r.Failed != 0 || r.NoACK != 0 || r.BYEsFailed != 0 || r.SilentStreams != 0 || r.PeakConcurrent != 50 {
		s.t.Errorf("want 50 calls up at once, none failed and no one-way audio: %+v", r)
	}
	// 100 streams of 50 packets a second for 8 s
	if r.RTP.Sent < 35000 || r.RTP.Received < r.RTP.Sent*99/100 || r.RTP.Foreign != 0 || r.RTP.AuthFailures != 0 {
		s.t.Errorf("audio: %+v", r.RTP)
	}
	if got := s.callSlots(); got != 0 {
		s.t.Errorf("%d calls left on the SBC", got)
	}
	return r
}

// The load generator, run as built against the real Kamailio and RTPEngine: 50 calls up at once, audio both ways.
func TestLoadGeneratorCarriesCallsWithMediaThroughTheSBC(t *testing.T) {
	s := loadSBC(t, "")
	before := s.udpSent()
	r := s.load("-io", "socket")
	relayed := s.udpSent() - before
	// the generator and the SBC share an address here, so check that the audio really crossed the relay: every packet is then sent twice
	if relayed < r.RTP.Sent+r.RTP.Received*9/10 {
		t.Errorf("the container sent %d UDP datagrams for %d audio packets of the generator: the relay did not carry them", relayed, r.RTP.Sent)
	}
}

// The same with batched audio. Datagrams of a raw socket are not in the UDP counter, so what it counts is the relay's own.
func TestLoadGeneratorBatchedAudioCrossesTheSBC(t *testing.T) {
	s := loadSBC(t, "")
	before := s.udpSent()
	r := s.load("-io", "batch")
	relayed := s.udpSent() - before
	if r.Generator.IO != "batch" || relayed < r.RTP.Received*9/10 {
		t.Errorf("io %q; the container sent %d UDP datagrams for %d audio packets received", r.Generator.IO, relayed, r.RTP.Received)
	}
}

// media_security off: the relay ends the SRTP of the caller.
func TestLoadGeneratorSRTPCallerLeg(t *testing.T) {
	s := loadSBC(t, "off")
	s.load("-srtp", "caller")
}

// The same suite on both legs: RTPEngine passes the keys on, and so need not decrypt anything.
func TestLoadGeneratorSRTPBothLegsSameSuiteIsPassedThrough(t *testing.T) {
	s := loadSBC(t, "")
	if r := s.load("-srtp", "both"); r.SRTP.PassedThrough != 50 || r.SRTP.Rekeyed != 0 {
		t.Errorf("%+v", r.SRTP)
	}
}

// Another suite on the far leg: the relay has keys of its own on both legs, so it decrypts and encrypts every packet.
// This is the configuration to measure (docs/LOADTEST.md).
func TestLoadGeneratorSRTPBothLegsOtherSuiteIsRekeyed(t *testing.T) {
	s := loadSBC(t, "")
	if r := s.load("-srtp", "both", "-srtp-trunk-suite", "AES_CM_128_HMAC_SHA1_32"); r.SRTP.Rekeyed != 50 || r.SRTP.PassedThrough != 0 {
		t.Errorf("%+v", r.SRTP)
	}
}
