// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
)

func TestTheWarningOfACommitIsShown(t *testing.T) {
	var out bytes.Buffer
	s := &Shell{Out: &out}
	s.commitWarning(api.CommitResponse{})
	if out.Len() != 0 {
		t.Errorf("%q", out.String())
	}
	s.commitWarning(api.CommitResponse{Warning: "test the cables\x1b[2J"})
	if got := out.String(); got != "WARNING: test the cables[2J\n" && got != "WARNING: test the cables?[2J\n" && got != "WARNING: test the cables [2J\n" {
		t.Errorf("%q", got)
	}
}
