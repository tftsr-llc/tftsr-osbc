// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// startRecording builds the recording client and its lookup helper from the source and starts them beside the signalling service, with the file the renderer made.
func (s *sbc) startRecording() {
	s.t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		s.t.Fatal(err)
	}
	for _, name := range []string{"osbc-dialog", "osbc-siprec"} {
		if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(s.dir, name), "./cmd/"+name); err != nil {
			s.t.Fatalf("building %s: %v\n%s", name, err, out)
		}
	}
	if out, err := s.exec("mkdir", "-p", filepath.Dir(config.SIPRECLookupSocket), filepath.Dir(config.SIPRECStatusFile)); err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
	for _, cmd := range []string{"/work/osbc-dialog -socket " + config.SIPRECLookupSocket + " >/work/osbc-dialog.log 2>&1", "/work/osbc-siprec run -config /work/" + SIPRECConfigFile + " >/work/osbc-siprec.log 2>&1"} {
		if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "sh", "-c", "exec "+cmd); err != nil {
			s.t.Fatalf("%v\n%s", err, out)
		}
	}
	s.t.Cleanup(func() {
		if s.t.Failed() {
			for _, name := range []string{"osbc-dialog.log", "osbc-siprec.log"} {
				b, _ := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // path built from a directory this test created
				s.t.Logf("%s:\n%s", name, b)
			}
		}
	})
}

func (s *sbc) recordingStatus() siprec.Stats {
	out, _ := s.exec("cat", config.SIPRECStatusFile)
	var st siprec.ServiceStatus
	_ = json.Unmarshal([]byte(out), &st)
	return st.Stats
}

// The whole way of a recording with the real script, relay and recording client: the recording server takes one of the two codecs of the call, and not the digits. The
// call is recorded, its own audio is whole, and when it goes over to the codec that was not taken the status says so.
func TestACallIsRecordedAtAServerThatTakesSomeOfItsCodecs(t *testing.T) {
	s := newSBC(t)
	ent := nenaLicense()
	ent.Features = append(ent.Features, license.FeatureSIPREC)
	s.ent = &ent
	s.boot(func(c *config.Config) {
		recordConfig(true, false)(c)
		c.SIPREC.Servers = []string{s.ip + ":5090"}
	}, nil, nil)
	s.startRecording()
	result := s.probeAsyncFor(2*time.Minute, "record-call:PCMU,PCMA,telephone-event:PCMU,PCMA,telephone-event:PCMU")
	s.waitFor("recorded", 60*time.Second)
	wait(t, 45*time.Second, "the status counts the call that is in the codec the server did not take", func() bool {
		st := s.recordingStatus()
		return st.Active == 1 && st.Unheard == 1 && st.Started == 1 && st.NotRecorded == 0
	})
	s.signal("finish")
	if got, want := result(), "recorded=[0 8 101],[0 8 101] call=[0 8 101],[0 8 101] ended=yes"; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	log, err := os.ReadFile(filepath.Join(s.dir, "osbc-siprec.log")) //nolint:gosec // path built from a directory this test created
	if err != nil || strings.Count(string(log), "uses the codec PCMA/8000, which the recording server did not take") != 1 {
		t.Errorf("%v: %s", err, log)
	}
}
