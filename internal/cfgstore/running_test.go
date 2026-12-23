// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTheRunningDocumentIsReadFromTheStateFile(t *testing.T) {
	d := t.TempDir()
	digest := strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(d, stateFile), []byte(`{"format":1,"running":"`+digest+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, cfgPrefix+digest+".json"), []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := ReadRunningDocument(d)
	if err != nil || string(b) != `{"a":1}` {
		t.Fatalf("%q %v", b, err)
	}
	for name, state := range map[string]string{
		"no running":       `{"format":1}`,
		"a path as digest": `{"format":1,"running":"../../etc/passwd"}`,
		"not json":         `nope`,
		"a missing doc":    `{"format":1,"running":"` + strings.Repeat("cd", 32) + `"}`,
	} {
		if err := os.WriteFile(filepath.Join(d, stateFile), []byte(state), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRunningDocument(d); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := ReadRunningDocument(filepath.Join(d, "none")); err == nil {
		t.Error("a folder that is not there")
	}
}

// The store folder belongs to the service user: a pipe, a link or an enormous file there must not hang or fool the root tool that reads it.
func TestTheRunningDocumentIsNotReadThroughAPipeALinkOrAHugeFile(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	good := `{"format":1,"running":"` + digest + `"}`
	within := func(f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { f(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("it hangs")
		}
	}
	d := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(d, stateFile), 0o600); err != nil {
		t.Skip("no fifo here")
	}
	within(func() {
		if _, err := ReadRunningDocument(d); err == nil {
			t.Error("a pipe was read")
		}
	})
	d = t.TempDir() // the document is a pipe
	if err := os.WriteFile(filepath.Join(d, stateFile), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(d, cfgPrefix+digest+".json"), 0o600); err != nil {
		t.Skip("no fifo here")
	}
	within(func() {
		if _, err := ReadRunningDocument(d); err == nil {
			t.Error("a pipe was read as the document")
		}
	})
	d = t.TempDir() // the document is a link to a file elsewhere
	other := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(other, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, stateFile), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(d, cfgPrefix+digest+".json")); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadRunningDocument(d); err == nil {
		t.Errorf("a link was followed: %q", b)
	}
	d = t.TempDir() // a document over the limit
	if err := os.WriteFile(filepath.Join(d, stateFile), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, cfgPrefix+digest+".json"), make([]byte, maxDoc+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRunningDocument(d); err == nil {
		t.Error("a huge document was read")
	}
}

// "Nothing was ever committed" is not "it cannot be read": who asks may go on without a configuration in the first case only.
func TestAStoreWithNothingCommittedIsToldFromOneThatCannotBeRead(t *testing.T) {
	doc := cfgPrefix + strings.Repeat("ab", 32) + ".json"
	for name, c := range map[string]struct {
		files map[string]string
		none  bool
	}{
		"an empty folder":              {nil, true},
		"a state with no version":      {map[string]string{stateFile: `{"format":1,"next":1,"versions":null}`}, true},
		"a candidate and no version":   {map[string]string{stateFile: `{"format":1,"next":1,"candidate":"x"}`, doc: "{}"}, true},
		"versions and nothing running": {map[string]string{stateFile: `{"format":1,"next":2,"versions":[{"number":1}]}`}, false},
		"documents and no state":       {map[string]string{doc: "{}"}, false},
		"a damaged state":              {map[string]string{stateFile: `{"format":1`}, false},
		"a state that is not ours":     {map[string]string{stateFile: `{}`}, false},
		"a digest that is none":        {map[string]string{stateFile: `{"format":1,"running":"x"}`}, false},
	} {
		d := t.TempDir()
		for n, b := range c.files {
			if err := os.WriteFile(filepath.Join(d, n), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ReadRunningDocument(d); err == nil || errors.Is(err, ErrNoRunning) != c.none {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadRunningDocument(filepath.Join(t.TempDir(), "none")); !errors.Is(err, ErrNoRunning) {
		t.Errorf("no store: %v", err)
	}
}
