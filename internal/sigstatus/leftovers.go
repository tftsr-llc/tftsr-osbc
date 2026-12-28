// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// leftoverBudget bounds how long the relay is asked about its sessions; what is not gone through by then is not known.
const leftoverBudget = 20 * time.Second

// OpenRelay opens the control port of the media relay of this host, which its own configuration names (and which must be on the loopback). It takes root
// or the relay's group: the configuration is readable by those only.
func OpenRelay(root string) func() (relay.Relay, error) {
	return func() (relay.Relay, error) {
		addr, err := relay.ListenTCPNG(filepath.Join(root, RelayConf))
		if err != nil {
			return nil, err
		}
		c := &relay.Client{Addr: addr, TCP: true}
		return c, c.Check()
	}
}

// LeftoverAudio asks the media relay of this host now how many sessions without a dialog carry audio (relay.CountLeftovers). A relay whose unit is
// down carries none; anything else that cannot be read is not known.
func LeftoverAudio(ctx context.Context, run Run, rpc binrpc.RPC, open func() (relay.Relay, error), now time.Time) relay.Leftovers {
	out, err := run("systemctl", "show", "rtpengine", "-p", "ActiveState")
	if state := strings.TrimSpace(string(out)); err == nil && (state == "ActiveState=inactive" || state == "ActiveState=failed") {
		return relay.Leftovers{}
	}
	rl, err := open()
	if err != nil {
		return relay.Leftovers{Sessions: -1}
	}
	if c, ok := rl.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	ctx, cancel := context.WithTimeout(ctx, leftoverBudget)
	defer cancel()
	return relay.CountLeftovers(ctx, rl, func(context.Context) (map[string]bool, error) {
		d, err := CollectDialogs(rpc, now)
		if err != nil {
			return nil, err
		}
		held := make(map[string]bool, len(d.CallIDs))
		for _, id := range d.CallIDs {
			held[id] = true
		}
		return held, nil
	}, now)
}
