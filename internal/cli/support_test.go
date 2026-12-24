// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// bundleHelper answers each request in the spool as the root helper does, until the test ends.
func bundleHelper(t *testing.T, c support.Client, state, body string, asked chan<- support.Request) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		for ; ctx.Err() == nil; time.Sleep(5 * time.Millisecond) {
			p := filepath.Join(c.Spool, support.RequestFile)
			b, err := os.ReadFile(p) //nolint:gosec // in a folder of the test
			if err != nil {
				continue
			}
			r, err := support.ParseRequest(b, time.Now())
			if err != nil {
				t.Error(err)
				return
			}
			sum := sha256.Sum256([]byte(body))
			st := support.Status{State: state, ID: r.ID, Detail: "the reason", Name: "osbc-support-x.osbcsup", Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:]), Expires: time.Now().Add(time.Hour), Parts: []support.PartReport{{ID: "trace", Notes: []string{"no call"}}}}
			sb, _ := json.Marshal(st)
			root, err := os.OpenRoot(c.State)
			if err == nil {
				err = support.WriteFile(root, support.BundleFile, []byte(body))
			}
			if err == nil {
				err = support.WriteFile(root, support.StatusFile, sb)
			}
			if err != nil {
				t.Error(err)
			}
			_ = root.Close()
			_ = os.Remove(p)
			asked <- r
		}
	}()
}

func TestTheSupportBundleFromTheCommandLine(t *testing.T) {
	supportPoll = 5 * time.Millisecond
	c := support.Client{Spool: t.TempDir(), State: t.TempDir()}
	e := newEnvWith(t, func(d *api.Deps) { d.Support = &c })
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	do := func(line string) (string, error) {
		out.Reset()
		err := s.Exec(context.Background(), line)
		return out.String(), err
	}
	if got, err := do("support list"); err != nil || !strings.Contains(got, "* Call records") || !strings.Contains(got, "never in it: passwords") {
		t.Errorf("%v %s", err, got)
	}
	if _, err := do("support download"); err == nil || !strings.Contains(err.Error(), "no finished bundle") {
		t.Errorf("%v", err)
	}
	asked := make(chan support.Request, 5)
	body := strings.Repeat("sealed ", 2000000) // more than the client takes of any other answer
	bundleHelper(t, c, support.StateDone, body, asked)
	got, err := do("support make 5 call-id a@b note no sound at 9:15, local time")
	if err != nil || !strings.Contains(got, "SHA-256 ") || !strings.Contains(got, "trace: no call") || !strings.Contains(got, "telephone numbers and locations") {
		t.Fatalf("%v %s", err, got)
	}
	if r := <-asked; r.CallID != "a@b" || r.What != "no sound at 9:15, local time" || r.To.Sub(r.From) != 5*time.Hour || r.By != "alice" {
		t.Errorf("%+v", r)
	}
	file := filepath.Join(t.TempDir(), "x.osbcsup")
	if got, err := do("support download " + file); err != nil || !strings.Contains(got, file) {
		t.Fatalf("%v %s", err, got)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != body { //nolint:gosec // in a folder of the test
		t.Errorf("%d bytes, %v", len(b), err)
	}
	if _, err := do("support download " + file); err == nil || !strings.Contains(err.Error(), "never replaces") {
		t.Errorf("%v", err)
	}
	for _, bad := range []string{"support make 0", "support make 999", "support make x", "support make call-id", "support make note", "support make 2 3", "support show x"} {
		if _, err := do(bad); err == nil {
			t.Errorf("%s: taken", bad)
		}
	}
	if _, err := do("support delete"); err != nil {
		t.Error(err)
	}
	if r := <-asked; r.Action != support.ActionDelete {
		t.Errorf("%+v", r)
	}
}

func TestABundleThatFailsIsAnError(t *testing.T) {
	supportPoll = 5 * time.Millisecond
	c := support.Client{Spool: t.TempDir(), State: t.TempDir()}
	e := newEnvWith(t, func(d *api.Deps) { d.Support = &c })
	e.user("alice", auth.RoleAdmin)
	asked := make(chan support.Request, 5)
	bundleHelper(t, c, support.StateFailed, "", asked)
	s, _, _ := e.loggedIn("alice")
	if err := s.Exec(context.Background(), "support make"); err == nil || !strings.Contains(err.Error(), "the reason") {
		t.Errorf("%v", err)
	}
	// one that is refused while an older one stays
	r := <-asked
	b, err := json.Marshal(support.Status{State: support.StateDone, ID: "0", Expires: time.Now().Add(time.Hour), Ends: []support.End{{ID: r.ID, By: "alice", State: support.StateFailed, Detail: "less than 1 GB"}}})
	if err == nil {
		err = os.WriteFile(filepath.Join(c.State, support.StatusFile), b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	s2, out, _ := e.loggedIn("alice")
	if err := s2.Exec(context.Background(), "support show"); err != nil || !strings.Contains(out.String(), "a newer one, asked for by alice") || !strings.Contains(out.String(), "less than 1 GB") {
		t.Errorf("%v %s", err, out)
	}
}
