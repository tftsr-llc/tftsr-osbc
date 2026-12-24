// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// What this node heard and what was confirmed of the other one belongs to the key of the pair: with a key that the console made or took, nothing of it counts, so a
// node with a new key neither powers a peer off that it never heard nor takes over on an old word.
func TestAnotherKeyFromTheConsoleEndsWhatIsKnownOfThePeer(t *testing.T) {
	pair := ha.Runtime{NodeID: 2, Link: ha.RuntimePath{Local: netip.MustParseAddr("172.16.0.2"), Peer: netip.MustParseAddr("172.16.0.1")},
		Second: ha.RuntimePath{Local: netip.MustParseAddr("172.16.1.2"), Peer: netip.MustParseAddr("172.16.1.1")}}
	up := func() (time.Duration, error) { return time.Hour, nil }
	var words bytes.Buffer
	for _, d := range []func(dir string) error{
		func(dir string) error { return AsHA(dir, "create", nil, io.Discard) },
		func(dir string) error { return AsHA(dir, "enter", strings.NewReader(words.String()), io.Discard) },
	} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a folder
			t.Fatal(err)
		}
		words.Reset()
		for range 2 { // the words are of a key that this node does not have
			if err := AsHA(dir, "create", nil, io.Discard); err != nil {
				t.Fatal(err)
			}
			if words.Len() == 0 {
				if err := AsHA(dir, "show", nil, &words); err != nil {
					t.Fatal(err)
				}
			}
		}
		heard, off := filepath.Join(dir, "peer-heard"), filepath.Join(dir, "peer-off")
		known := func() (formed bool, kept string) {
			k, err := ha.LoadKey(filepath.Join(dir, "key"))
			if err != nil {
				t.Fatal(err)
			}
			return ha.OpenPairRecord(heard, k, pair).Formed(), ha.OpenOffNote(off, "boot-1", k, pair, true, up).Kept()
		}
		k, err := ha.LoadKey(filepath.Join(dir, "key"))
		if err != nil {
			t.Fatal(err)
		}
		if err := ha.OpenPairRecord(heard, k, pair).Keep([2]bool{true, true}); err != nil {
			t.Fatal(err)
		}
		if err := ha.OpenOffNote(off, "boot-1", k, pair, true, up).Keep("hand"); err != nil {
			t.Fatal(err)
		}
		if formed, kept := known(); !formed || kept != "hand" {
			t.Fatalf("the notes do not count with their own key: %v %q", formed, kept)
		}
		if err := d(dir); err != nil {
			t.Fatal(err)
		}
		if formed, kept := known(); formed || kept != "" {
			t.Errorf("with another key: the pair counts as formed %v, the peer as off %q", formed, kept)
		}
	}
}
