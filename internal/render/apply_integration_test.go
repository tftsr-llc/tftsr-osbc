// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// A configuration that does not fit in the memory is refused by the real check in words an operator understands. Nothing restarts, and the files are as they were.
func TestAConfigurationTooLargeForTheMemoryIsRefusedBeforeAnyRestart(t *testing.T) {
	root := render.FixtureDir(t)
	restarts := 0
	a := &cfgstore.SystemApplier{
		Root: root,
		Entitlements: func() license.Entitlements {
			e := license.Free()
			e.Features = append(e.Features, license.FeatureNENA)
			return e
		},
		Check: func(context.Context) error {
			return config.CheckWithMemory(func(mb int) error { _, err := render.CheckInstalled(root, mb); return err }) //nolint:contextcheck // the harness has a limit of its own
		},
		Restart: func(context.Context) error { restarts++; return nil },
	}
	large := render.TooLargeConfiguration()
	small := large
	small.Routing, small.NumberRules, small.Trunks = nil, nil, large.Trunks[:2]
	if err := a.Apply(small); err != nil || restarts != 1 {
		t.Fatalf("%v, %d restarts", err, restarts)
	}
	script := func() string {
		b, err := os.ReadFile(filepath.Join(root, "etc/kamailio/routes.cfg")) //nolint:gosec // test path
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	was := script()
	err := a.Apply(large)
	if !errors.Is(err, config.ErrTooLarge) {
		t.Errorf("%v", err)
	}
	t.Logf("the operator reads: %v", err)
	if restarts != 1 || script() != was {
		t.Errorf("%d restarts, the files as they were: %v", restarts, script() == was)
	}
}
