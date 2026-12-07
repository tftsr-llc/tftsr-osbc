// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An apply that throws a damaged quiesce state away ends whatever it said, so it says so.
func TestAnApplyThatReplacesADamagedQuiesceStateSaysSo(t *testing.T) {
	a, _, root := newApplier(t)
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "quiesce state") {
		t.Fatalf("nothing was damaged: %s", out.String())
	}
	if err := os.WriteFile(filepath.Join(root, "etc/kamailio/dbtext/osbc_maint"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(cfg(5061)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the quiesce state was damaged and is replaced") {
		t.Errorf("not said: %q", out.String())
	}
}
