// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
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

// Until a quiesced standby is kept from taking over (docs/MAINTENANCE.md), a quiesced SBC does not become a node of a pair.
func TestAQuiescedSBCIsNotMadePartOfAPair(t *testing.T) {
	a, calls, root := haApplier(t)
	if err := deploy.SetMaintenance(root, 503); err != nil {
		t.Fatal(err)
	}
	err := a.Apply(pairNode())
	if err == nil || !strings.Contains(err.Error(), "quiesced") {
		t.Fatalf("%v", err)
	}
	if _, serr := os.Stat(runtimeFile(root)); serr == nil || len(calls.actions) != 0 {
		t.Errorf("the pair was set up: %v %v", serr, calls.actions)
	}
	if _, serr := os.Stat(filepath.Join(root, "etc/kamailio/kamailio.cfg")); serr == nil {
		t.Error("files were installed")
	}
	if err := a.Apply(cfg(5060)); err != nil {
		t.Errorf("a single SBC takes a configuration while quiesced: %v", err)
	}
	if err := deploy.SetMaintenance(root, 0); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
}

func TestAnApplyOfAPairHoldsThePairLock(t *testing.T) {
	a, calls, root := haApplier(t)
	held := false
	a.HAService = func(ctx context.Context, action string) error {
		if unlock, err := deploy.LockPair(root, 50*time.Millisecond); err != nil {
			held = true
		} else {
			unlock()
		}
		return calls.do(ctx, action)
	}
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Error("a quiesce could start while the node joins the pair")
	}
}
