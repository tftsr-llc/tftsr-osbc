// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
)

// heldPrefix is the start of the name of a file that waits for the other file of its pair. No area takes such a name.
const heldPrefix = ".held-"

// pairsIn is the pairs that the signalling service uses, by the names of their files, when both are in dir. A host with no profile has none.
func pairsIn(env Env, dir string) ([]tlspair.Pair, error) {
	if env.TLSConfig == "" {
		return nil, nil
	}
	b, err := os.ReadFile(env.TLSConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the TLS profile of the signalling service cannot be read, so no file is changed")
	}
	var out []tlspair.Pair
	for _, p := range tlspair.InUse(string(b)) {
		if filepath.Dir(p.Cert) == filepath.Clean(dir) && filepath.Dir(p.Key) == filepath.Clean(dir) {
			out = append(out, tlspair.Pair{Cert: filepath.Base(p.Cert), Key: filepath.Base(p.Key)})
		}
	}
	return out, nil
}

// putPaired writes a file of the tls area. The signalling service does not start with a certificate and a key that do not match, and a renewal of both is two uploads:
// a file that would leave a pair in use not matching is kept aside, out of the way of a start in between, until the rest of the pair has come; then all of them are
// put in place. waits is the names it still needs (none: the file is in place).
func putPaired(root *os.Root, pairs []tlspair.Pair, name string, content []byte, write func(name string, content []byte) error) (waits []string, err error) {
	next := map[string][]byte{name: content}
	if broken(root, pairs, next, name) == nil {
		if err := write(name, content); err != nil {
			return nil, err
		}
		_ = root.Remove(heldPrefix + name)
		return nil, nil
	}
	// the files that hang together with this one: those of its pairs, and of the pairs that share a file with them
	set := map[string]bool{name: true}
	for grown := true; grown; {
		grown = false
		for _, p := range pairs {
			if set[p.Cert] != set[p.Key] {
				set[p.Cert], set[p.Key], grown = true, true, true
			}
		}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
		if _, ok := next[n]; ok {
			continue
		}
		if b, err := readSmall(root, heldPrefix+n, MaxContent); err == nil {
			next[n] = b
		}
	}
	for _, n := range broken(root, pairs, next, names...) {
		if _, ok := next[n]; !ok {
			waits = append(waits, n)
		}
	}
	if len(broken(root, pairs, next, names...)) > 0 {
		if len(waits) == 0 { // every file has come and they do not match: the others are the ones to bring again
			for _, n := range names {
				if n != name {
					waits = append(waits, n)
				}
			}
			sort.Strings(waits)
		}
		return waits, writeIn(root, heldPrefix+name, content, os.Geteuid(), os.Getegid(), 0o600)
	}
	// All of them at once, as far as a folder can: what is in place is remembered, so that a write that fails leaves the pair that was there.
	before := map[string][]byte{}
	for n := range next {
		if b, err := readSmall(root, n, MaxContent); err == nil {
			before[n] = b
		}
	}
	var done []string
	for n, b := range next {
		if err := write(n, b); err != nil {
			for _, d := range done {
				if old, ok := before[d]; ok {
					_ = write(d, old)
				}
			}
			return nil, err
		}
		done = append(done, n)
	}
	for n := range next {
		_ = root.Remove(heldPrefix + n)
	}
	return nil, nil
}

// broken is the names of the files in the pairs of the names given that would not match with next in place. A pair that has a file missing is not one yet.
func broken(root *os.Root, pairs []tlspair.Pair, next map[string][]byte, names ...string) []string {
	get := func(n string) []byte {
		if b, ok := next[n]; ok {
			return b
		}
		b, _ := readSmall(root, n, MaxContent)
		return b
	}
	var out []string
	for _, p := range pairs {
		if !slices.Contains(names, p.Cert) && !slices.Contains(names, p.Key) {
			continue
		}
		if c, k := get(p.Cert), get(p.Key); c != nil && k != nil && tlspair.Check(c, k) != nil {
			for _, n := range []string{p.Cert, p.Key} {
				if !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// isHeld says whether a file under that name waits for the other file of its pair.
func isHeld(root *os.Root, name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	fi, err := root.Lstat(heldPrefix + name)
	return err == nil && fi.Mode().IsRegular()
}
