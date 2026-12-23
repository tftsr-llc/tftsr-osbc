// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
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
