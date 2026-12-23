// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// tlsPairs refuses a node whose signalling service would not start again because a certificate and a key it uses do not match, or one is missing: the restart of an
// upgrade would end its calls, and so would the restart of the way back. A pair that cannot be judged is said on the record and is no reason to refuse.
func tlsPairs(o options, audit func(event string, kv ...string)) error {
	b, err := os.ReadFile(filepath.Join(o.Root, "etc/kamailio/tls.cfg")) //nolint:gosec // the profile this SBC generated
	if errors.Is(err, fs.ErrNotExist) {
		return nil // no TLS
	}
	note := func(err error) { audit("tls-pair-not-judged", "error="+upgrade.CleanLine(err.Error(), 200)) }
	if err != nil {
		note(errors.New("the TLS profile cannot be read"))
		return nil //nolint:nilerr // not judged is on the record and is no reason to refuse
	}
	return tlspair.CheckProfile(o.Root, string(b), note)
}
