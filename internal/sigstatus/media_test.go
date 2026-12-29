// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

func TestTheWatchOverTheMediaIsPublishedAndRead(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "media.json")
	if _, err := ReadMedia(p, now); err == nil {
		t.Error("no file gave a report")
	}
	in := MediaInfo{Version: 1, Time: now, Unexpected: relay.MediaReport{Total: 2, Now: 1, Since: now, Names: []string{"a"}}}
	if err := PublishMedia(p, in); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("%v %v", fi.Mode(), err)
	}
	got, err := ReadMedia(p, now.Add(time.Minute))
	if err != nil || got.Unexpected.Total != 2 || got.Unexpected.Names[0] != "a" {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := ReadMedia(p, now.Add(MaxMediaAge+time.Second)); err == nil {
		t.Error("an old report was taken")
	}
	if _, err := ReadMedia(p, now.Add(-2*time.Minute)); err == nil {
		t.Error("a report from the future was taken")
	}
	if err := os.Chmod(p, 0o666); err != nil { //nolint:gosec // the test of the check
		t.Fatal(err)
	}
	if _, err := ReadMedia(p, now); err == nil {
		t.Error("a file others can write was taken")
	}
}

// The report reaches the status, and with it the alarms and the metrics; an old one does not, nor any on a host without the relay.
func TestTheStatusCarriesTheReportOnTheSourcesOfMedia(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	old := MediaFile
	MediaFile = filepath.Join(t.TempDir(), "media.json")
	defer func() { MediaFile = old }()
	cmds := collectCmds()
	if st := Collect(fakeRun(cmds, nil), now); st.Media != nil {
		t.Errorf("no report: %+v", st.Media)
	}
	in := MediaInfo{Version: 1, Time: now, Incomplete: true, Unexpected: relay.MediaReport{Total: 2}, ChangedEmergency: relay.MediaReport{Total: 1, Now: 1, Names: []string{"a (emergency)"}}}
	if err := PublishMedia(MediaFile, in); err != nil {
		t.Fatal(err)
	}
	if st := Collect(fakeRun(cmds, nil), now); st.Media == nil || st.Media.Unexpected.Total != 2 || st.Media.ChangedEmergency.Now != 1 || !st.Media.Incomplete {
		t.Errorf("%+v", st.Media)
	}
	if st := Collect(fakeRun(cmds, nil), now.Add(MaxMediaAge+time.Minute)); st.Media != nil {
		t.Errorf("an old report: %+v", st.Media)
	}
	cmds["systemctl show rtpengine -p LoadState,ActiveState,SubState,NRestarts"] = "LoadState=not-found\nActiveState=inactive\nNRestarts=0\n"
	if st := Collect(fakeRun(cmds, nil), now); st.Media != nil {
		t.Errorf("no relay here: %+v", st.Media)
	}
}
