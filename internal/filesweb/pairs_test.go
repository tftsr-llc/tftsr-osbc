// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
)

// pairRig is a host whose signalling service uses the pairs given (certificate, key), with the files that are there already.
func pairRig(t *testing.T, there map[string][]byte, pairs ...[2]string) *rig {
	t.Helper()
	r := newRig(t)
	profile := ""
	for _, p := range pairs {
		profile += "[server:any]\ncertificate = " + filepath.Join(r.tls, p[0]) + "\nprivate_key = " + filepath.Join(r.tls, p[1]) + "\n"
	}
	r.env.TLSConfig = filepath.Join(t.TempDir(), "tls.cfg")
	if err := os.WriteFile(r.env.TLSConfig, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	for n, b := range there {
		if err := os.WriteFile(filepath.Join(r.tls, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *rig) put(t *testing.T, name string, b []byte) Result {
	t.Helper()
	res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: name, Content: b})
	if !res.OK {
		t.Fatalf("%s: %+v", name, res)
	}
	return res
}

func (r *rig) has(t *testing.T, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(r.tls, name)) //nolint:gosec // the test's own folder
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s is not the file expected (%v)", name, err)
	}
}

func (r *rig) count(t *testing.T, want int) {
	t.Helper()
	if ents, err := os.ReadDir(r.tls); err != nil || len(ents) != want {
		t.Errorf("%d files in the folder, want %d: %v %v", len(ents), want, ents, err)
	}
}

// A renewal under the names in use takes two uploads. Whichever comes first is kept aside, so that a start in between finds the pair that matches.
func TestARenewalUnderTheNamesInUseIsPutInPlaceWhenThePairIsWhole(t *testing.T) {
	end := time.Now().Add(time.Hour)
	c1, k1 := certPEM(t, "old", end)
	c2, k2 := certPEM(t, "new", end)
	next := map[string][]byte{"s.crt": c2, "s.key": k2}
	for _, order := range [][2]string{{"s.crt", "s.key"}, {"s.key", "s.crt"}} {
		r := pairRig(t, map[string][]byte{"s.crt": c1, "s.key": k1}, [2]string{"s.crt", "s.key"})
		res := r.put(t, order[0], next[order[0]])
		if !res.Held || len(res.WaitsFor) != 1 || res.WaitsFor[0] != order[1] {
			t.Errorf("%v: %+v", order, res)
		}
		r.has(t, "s.crt", c1)
		r.has(t, "s.key", k1)
		files := r.do(t, Request{Op: OpList}).Files
		if len(files) != 2 {
			t.Errorf("%v: %+v", order, files)
		}
		for _, f := range files {
			if f.Waiting != (f.Name == order[0]) {
				t.Errorf("%v: listed %+v", order, f)
			}
		}
		if fi, err := os.Stat(filepath.Join(r.tls, ".held-"+order[0])); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the file kept aside: %v %v", fi, err)
		}
		if res := r.put(t, order[1], next[order[1]]); res.Held {
			t.Errorf("%v: %+v", order, res)
		}
		r.has(t, "s.crt", c2)
		r.has(t, "s.key", k2)
		r.count(t, 2)
		if fi, err := os.Stat(filepath.Join(r.tls, order[0])); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%v %v", fi, err)
		}
	}
}

func TestACertificateForTheKeyInUseAndTheFirstFilesOfAHostArePutAtOnce(t *testing.T) {
	c1, k1 := certPEM(t, "a", time.Now().Add(time.Hour))
	c2, _ := certPEM(t, "b", time.Now().Add(time.Hour))
	r := pairRig(t, nil, [2]string{"s.crt", "s.key"})
	if r.put(t, "s.crt", c1).Held || r.put(t, "s.key", k1).Held {
		t.Error("the first files of a host were kept aside")
	}
	if !r.put(t, "s.crt", c2).Held {
		t.Error("a certificate of another key was put in place")
	}
	if r.put(t, "s.crt", c1).Held { // the operator goes back: the file kept aside is dropped
		t.Error("the certificate of the key in use was kept aside")
	}
	r.count(t, 2)
	if r.put(t, "next.crt", c2).Held {
		t.Error("a file nothing uses was kept aside")
	}
}

func TestAKeyThatTwoCertificatesUseChangesWithBoth(t *testing.T) {
	end := time.Now().Add(time.Hour)
	c1, k1 := certPEM(t, "old", end)
	c2, k2 := certPEM(t, "new", end)
	r := pairRig(t, map[string][]byte{"a.crt": c1, "b.crt": c1, "s.key": k1}, [2]string{"a.crt", "s.key"}, [2]string{"b.crt", "s.key"})
	if !r.put(t, "s.key", k2).Held {
		t.Error("the key alone")
	}
	if res := r.put(t, "a.crt", c2); !res.Held || len(res.WaitsFor) != 1 || res.WaitsFor[0] != "b.crt" {
		t.Errorf("the first certificate: %+v", res)
	}
	r.has(t, "a.crt", c1)
	if r.put(t, "b.crt", c2).Held {
		t.Error("the last certificate")
	}
	r.has(t, "a.crt", c2)
	r.has(t, "b.crt", c2)
	r.has(t, "s.key", k2)
	r.count(t, 3)
}

func TestAProfileThatCannotBeReadChangesNoFile(t *testing.T) {
	c, _ := certPEM(t, "a", time.Now().Add(time.Hour))
	r := newRig(t)
	r.env.TLSConfig = t.TempDir() // a folder
	if res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "s.crt", Content: c}); res.OK {
		t.Errorf("%+v", res)
	}
	r.env.TLSConfig = filepath.Join(t.TempDir(), "absent") // a host with no configuration yet
	r.put(t, "s.crt", c)
}

// placerOf writes for real in the folder, with the steps the test puts in the way.
func placerOf(root *os.Root) placer {
	return placer{
		stage:  func(b []byte) (string, error) { return stageIn(root, b, os.Geteuid(), os.Getegid(), 0o640) },
		rename: root.Rename,
	}
}

func TestAFailureWhileAPairIsPutInPlace(t *testing.T) {
	end := time.Now().Add(time.Hour)
	c1, k1 := certPEM(t, "old", end)
	c2, k2 := certPEM(t, "new", end)
	pairs := []tlspair.Pair{{Cert: "s.crt", Key: "s.key"}}
	start := func(t *testing.T) (*rig, *os.Root) {
		r := pairRig(t, map[string][]byte{"s.crt": c1, "s.key": k1}, [2]string{"s.crt", "s.key"})
		r.put(t, "s.crt", c2)
		root, err := os.OpenRoot(r.tls)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		return r, root
	}

	t.Run("a file that cannot be written", func(t *testing.T) {
		r, root := start(t)
		p := placerOf(root)
		stage, n := p.stage, 0
		p.stage = func(b []byte) (string, error) {
			if n++; n == 2 {
				return "", errors.New("the disk is full")
			}
			return stage(b)
		}
		if _, err := putPaired(root, pairs, "s.key", k2, p); err == nil {
			t.Error("no error")
		}
		r.has(t, "s.crt", c1)
		r.has(t, "s.key", k1)
		r.count(t, 3) // the pair and the file that waited: nothing is left of the other
	})
	t.Run("a rename that fails after another", func(t *testing.T) {
		r, root := start(t)
		p := placerOf(root)
		rename, n := p.rename, 0
		p.rename = func(from, to string) error {
			if n++; n == 2 {
				return errors.New("no")
			}
			return rename(from, to)
		}
		_, err := putPaired(root, pairs, "s.key", k2, p)
		if err == nil || !strings.Contains(err.Error(), "s.crt is replaced") || !strings.Contains(err.Error(), "s.key is not") {
			t.Errorf("the error does not say what is in place: %v", err)
		}
		r.count(t, 3)
		// as the error says: the file that is missing is uploaded again
		if r.put(t, "s.key", k2).Held {
			t.Error("the missing file was kept aside")
		}
		r.has(t, "s.crt", c2)
		r.has(t, "s.key", k2)
		r.count(t, 2)
	})
	t.Run("the first rename fails", func(t *testing.T) {
		r, root := start(t)
		p := placerOf(root)
		p.rename = func(string, string) error { return errors.New("no") }
		if _, err := putPaired(root, pairs, "s.key", k2, p); err == nil || strings.Contains(err.Error(), "replaced") {
			t.Errorf("%v", err)
		}
		r.has(t, "s.crt", c1)
		r.has(t, "s.key", k1)
		r.count(t, 3)
	})
}

// A key that waits is key material that nothing uses: it does not stay when the pair is right without it, when its name is removed, or for good.
func TestAKeyKeptAsideDoesNotStay(t *testing.T) {
	end := time.Now().Add(time.Hour)
	c1, k1 := certPEM(t, "old", end)
	_, k2 := certPEM(t, "new", end)
	held := func(r *rig) bool {
		_, err := os.Lstat(filepath.Join(r.tls, ".held-s.key"))
		return err == nil
	}
	start := func() *rig {
		r := pairRig(t, map[string][]byte{"s.crt": c1, "s.key": k1}, [2]string{"s.crt", "s.key"})
		if !r.put(t, "s.key", k2).Held || !held(r) {
			t.Fatal("not kept aside")
		}
		return r
	}
	r := start()
	if r.put(t, "s.crt", c1).Held || held(r) {
		t.Error("the other file of the pair was put again and matches: the key stayed")
	}
	r = start()
	if err := os.Remove(filepath.Join(r.tls, "s.key")); err != nil {
		t.Fatal(err)
	}
	if res := r.do(t, Request{Op: OpDelete, Area: AreaTLS, Name: "s.key"}); !res.OK || held(r) {
		t.Errorf("the name was removed: %+v", res)
	}
	if res := r.do(t, Request{Op: OpDelete, Area: AreaTLS, Name: "s.key"}); res.OK {
		t.Error("nothing is there to remove")
	}
	r = start()
	for days, want := range map[int]bool{6: true, 8: false} {
		at := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
		if held(r) {
			if err := os.Chtimes(filepath.Join(r.tls, ".held-s.key"), at, at); err != nil {
				t.Fatal(err)
			}
		} else {
			r = start()
			if err := os.Chtimes(filepath.Join(r.tls, ".held-s.key"), at, at); err != nil {
				t.Fatal(err)
			}
		}
		if r.do(t, Request{Op: OpList}); held(r) != want {
			t.Errorf("after %d days: %v", days, held(r))
		}
	}
}

// What cannot be judged is written as it was before pairs were looked at.
func TestAPairThatCannotBeJudgedIsNotKeptAside(t *testing.T) {
	c1, _ := certPEM(t, "a", time.Now().Add(time.Hour))
	odd := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	r := pairRig(t, map[string][]byte{"s.key": odd}, [2]string{"s.crt", "s.key"})
	if r.put(t, "s.crt", c1).Held {
		t.Error("kept aside")
	}
}
