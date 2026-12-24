// SPDX-License-Identifier: AGPL-3.0-only

// Package testimage names the image of the SBC that the integration tests run. Only tests use it.
package testimage

import (
	"cmp"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

const env = "OSBC_SBC_IMAGE"

// SBC is the image that `make sbc-image` builds, or the one that OSBC_SBC_IMAGE names. It is a function because go test keeps the result of a test with the variables it
// read while it ran: what a package reads at its start is not among them, and the result of one image would count for another.
func SBC() string { return cmp.Or(os.Getenv(env), "osbc-sbc:dev") }

// Need gives the image and ends the test when it is not there.
func Need(t testing.TB) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", SBC()).CombinedOutput(); err != nil { //nolint:gosec // a test
		Missing(t, "no image %s: %v %s", SBC(), err, out)
	}
	return SBC()
}

// Missing says what the test needs and does not have here. It skips the test, except when somebody named an image: they want it tested, and a skip would look like success.
func Missing(t testing.TB, format string, a ...any) {
	t.Helper()
	if os.Getenv(env) != "" {
		t.Fatalf(format, a...)
	}
	t.Skipf(format, a...)
}
