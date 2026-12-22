// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTheServiceRefusesWhatItIsNotTold(t *testing.T) {
	for _, args := range [][]string{{"-state", "relative"}, {"-config", "relative"}, {"extra"}, {"-bogus"}, {"-interval", "0s"}, {"-interval", "1h"}} {
		var out, errb bytes.Buffer
		if rc := realMain(context.Background(), args, &out, &errb); rc != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, rc, strings.TrimSpace(errb.String()))
		}
	}
}

func TestTheServiceRunsUntilItIsStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if rc := realMain(ctx, []string{"run", "-state", dir, "-config", dir + "/none.json"}, &out, &errb); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errb.String())
	}
}
