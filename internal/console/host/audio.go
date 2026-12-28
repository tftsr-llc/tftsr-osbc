// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// What a command of the console costs in live audio (internal/ha/audioloss.go). A command that would cost any is refused unless its line ends in the word anyway and
// the person types the phrase that the refusal named.

// audioLoss is the loss a call of the console would cause; none for a command that leaves the audio alone.
func (e *Env) audioLoss(ctx context.Context, call console.Call) ha.AudioLoss {
	var of func(bool, ha.NodeStatus, int) ha.AudioLoss
	switch call.Command.Name {
	case "restart", "poweroff":
		if call.Args["anyway"] != "" { // without it the calls are waited for, and nothing is cut by the command
			of = ha.HandoverAudioLoss
		}
	case "ha leave":
		of = ha.HandoverAudioLoss
	case "config rollback", "config import paste", "config import usb", "network revert", "backup restore", "upgrade recover": // each can restart the media relay
		of = ha.RelayRestartAudioLoss
	case "service restart":
		switch call.Args["service"] {
		case "ha":
			of = ha.HandoverAudioLoss
		case "media":
			of = ha.RelayRestartAudioLoss
		}
	}
	if of == nil || !e.exists(apiConf) { // an SBC that was never set up carries no call
		return ha.AudioLoss{}
	}
	var node ha.NodeStatus // nothing said: not the standby, and no hand-over to count on
	if uid, _, err := e.UID("osbc-ha"); err == nil {
		if st, _, err := ha.ReadNode(e.path("/run/osbc-ha/status.json"), e.Now(), uid); err == nil {
			node = st
		}
	}
	calls := 0
	if e.CallsUp != nil {
		calls = e.CallsUp()
	} else {
		calls = ha.CallsUp(e.path(sigstatus.DefaultFile), e.Now())
	}
	pair := e.exists("/etc/osbc-ha-runtime/runtime.json")
	loss := of(pair, node, calls)
	if pair && node.Role == "standby" { // it carries no audio
		return loss
	}
	return loss.WithLeftovers(pair, node, e.leftovers(ctx))
}

// leftovers asks the media relay about the sessions that no count of calls has.
func (e *Env) leftovers(ctx context.Context) relay.Leftovers {
	if e.Leftovers != nil {
		return e.Leftovers()
	}
	run := func(name string, args ...string) ([]byte, error) {
		out, err := e.output(ctx, name, args...)
		return []byte(out), err
	}
	socket := binrpc.Socket(strings.TrimPrefix(sigstatus.ControlSocket, "unix:"), 5*time.Second) //nolint:contextcheck // a call of the control socket is bounded by its own time limit
	return sigstatus.LeftoverAudio(ctx, run, socket, sigstatus.OpenRelay(e.Root), e.Now())
}

// audioDetail puts the loss into a record.
func audioDetail(detail map[string]string, l ha.AudioLoss) {
	n := func(v int) string {
		if v < 0 {
			return "unknown"
		}
		return strconv.Itoa(v)
	}
	detail["audio_calls"], detail["audio_emergency_calls"] = n(l.Calls), n(l.Emergency)
}

// anywayLine is how the command is typed with the word anyway.
func anywayLine(call console.Call) string {
	line := call.Command.Name
	for _, p := range call.Command.Params {
		if v, ok := call.Args[p.Name]; ok && p.Name != "anyway" {
			if p.Word != "" {
				v = p.Word
			}
			line += " " + v
		}
	}
	return fmt.Sprintf("%s anyway", line)
}
