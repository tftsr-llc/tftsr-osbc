// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheQuiesceRecordIsReadOnlyWhenItIsRootsAndPlain(t *testing.T) {
	d := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil { //nolint:gosec // a test file
			t.Fatal(err)
		}
		return p
	}
	// the owner in the test is this user (a real host: root, uid 0)
	uid := os.Geteuid()
	for name, c := range map[string]struct {
		body string
		mode os.FileMode
		want bool
	}{
		"quiesced":       {`{"code":503,"since":"2026-12-20T10:00:00Z"}`, 0o644, true},
		"not quiesced":   {`{"code":0,"since":"2026-12-20T10:00:00Z"}`, 0o644, false},
		"damaged":        {`{"code":`, 0o644, false},
		"another answer": {`{"code":486,"since":"2026-12-20T10:00:00Z"}`, 0o644, true},
		"group writable": {`{"code":503,"since":"2026-12-20T10:00:00Z"}`, 0o664, false},
		"not a code":     {`{"code":-1,"since":"2026-12-20T10:00:00Z"}`, 0o644, false},
		"huge":           {`{"code":503,"pad":"` + string(make([]byte, 5000)) + `"}`, 0o644, false},
	} {
		p := write(name+".json", c.body, c.mode)
		if err := os.Chmod(p, c.mode); err != nil {
			t.Fatal(err)
		}
		if got := QuiesceRecord(p, uid)(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if QuiesceRecord(filepath.Join(d, "none.json"), uid)() {
		t.Error("a record that is not there is a quiesce")
	}
	if QuiesceRecord(write("other.json", `{"code":503}`, 0o644), uid+1)() {
		t.Error("a record of another owner was believed")
	}
	link := filepath.Join(d, "link.json")
	if err := os.Symlink(filepath.Join(d, "quiesced.json"), link); err != nil {
		t.Fatal(err)
	}
	if QuiesceRecord(link, uid)() {
		t.Error("a link was followed")
	}
}
