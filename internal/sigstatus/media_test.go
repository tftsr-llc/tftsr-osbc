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
