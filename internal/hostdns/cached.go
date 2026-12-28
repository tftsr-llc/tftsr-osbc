// SPDX-License-Identifier: AGPL-3.0-only

package hostdns

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
)

// Cached gives, for each of the names (in lower case), the addresses the state in paths has calls taken from at the time of c: what another program may let in for
// as long as the signalling service does. It asks no name server and writes nothing. It is for a reader with more rights than the writer of the files: a file
// that is a link, no plain file or too large is not read, and no address comes out that a name server may not give (own: those of the SBC).
func Cached(c Clock, names []string, own []netip.Addr, paths ...string) (map[string][]netip.Addr, error) {
	out := map[string][]netip.Addr{}
	if len(paths) == 0 {
		return out, nil
	}
	f, err := newest(readForeign, paths)
	f.start(c)
	cfg := Config{Own: own}
	for written, n := range f.Names {
		name := strings.ToLower(written)
		if !slices.Contains(names, name) {
			continue
		}
		for i := range n.Addrs {
			if a := &n.Addrs[i]; a.left(f.Clock) > 0 && !cfg.refused(a.IP) {
				out[name] = append(out[name], a.IP)
			}
		}
	}
	return out, err
}

// readForeign is read for a file of a program with fewer rights.
func readForeign(path string) (*File, []string, error) {
	// not through a link, and without waiting for the other end of a pipe
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // fixed paths, opened as said
	if err != nil {
		return emptyFile(), nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("not a plain file")
	}
	if err != nil {
		return emptyFile(), nil, fmt.Errorf("hostdns: %w", &fs.PathError{Op: "read", Path: path, Err: err})
	}
	return parse(f)
}
