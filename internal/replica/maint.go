// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// The maintenance command: the one thing the standby is told to do that is not a copy of what the active node holds. It is a plain request (nothing in it is secret) that
// the relay of osbc-ha sends over the link with the key of the pair, so the standby knows it came from the other node, and it is carried out by the standby's own
// maintenance helper with every rule that helper has (the node must be a fresh standby, the pair healthy).
const (
	// MaintQuiesce is the command to refuse new calls with a SIP answer code; MaintResume to take calls again.
	MaintQuiesce = "quiesce"
	MaintResume  = "resume"
)

// PeerRefused is the standby's own refusal of a command, with its reason.
type PeerRefused struct{ Reason string }

func (e *PeerRefused) Error() string { return "the standby refused: " + e.Reason }

// ErrPeerUnreachable says the standby did not answer (it is off, or the link is down): what it did with the command is not known when the request had been sent.
var ErrPeerUnreachable = errors.New("replica: the standby did not answer")

const maxReason = 300

// AskMaint sends the command to the standby through call (the relay) and returns nil when the standby says it is done. The refusal of the standby is a *PeerRefused;
// no answer from it is ErrPeerUnreachable; anything else is an error of this node's side.
func AskMaint(ctx context.Context, call func(ctx context.Context, req []byte) ([]byte, error), action string, code int) error {
	m := map[string]any{"op": "maint", "action": action}
	switch {
	case action == MaintQuiesce && slices.Contains(render.DrainCodes, code):
		m["code"] = code
	case action == MaintResume && code == 0:
	default:
		return fmt.Errorf("replica: %q with code %d is not a maintenance command", action, code)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	ans, err := call(ctx, b)
	var re *ha.SyncRefused
	switch {
	case err == nil:
	case errors.As(err, &re) && len(re.Reason) >= len(PeerPrefix) && re.Reason[:len(PeerPrefix)] == PeerPrefix:
		why := cut(clean(re.Reason[len(PeerPrefix):]))
		if strings.Contains(why, "the outcome is not known") {
			return ErrPeerUnreachable // the standby may still carry the command out: say so, not that it refused
		}
		return &PeerRefused{Reason: why}
	case errors.As(err, &re) && len(re.Reason) >= len(UnreachablePrefix) && re.Reason[:len(UnreachablePrefix)] == UnreachablePrefix:
		return ErrPeerUnreachable
	default:
		return err
	}
	var got struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(ans, &got) != nil || got.Status != "done" {
		return errors.New("replica: the standby's answer to a maintenance command is not done")
	}
	return nil
}

func cut(s string) string {
	if len(s) > maxReason {
		return s[:maxReason]
	}
	return s
}
