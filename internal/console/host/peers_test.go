// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"slices"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/nettool"
)

// The members of proxy sets are peers too: no datagram of a network tool goes to a port that may carry their audio.
func TestTheMembersOfProxySetsArePeers(t *testing.T) {
	c := config.Config{ProxySets: []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "198.51.100.7"}, {Address: "198.51.101.0/24"}, {Address: "Nodes.example.com", Protocols: []string{"rtp"}}}}},
		Trunks: []config.Trunk{{Name: "a", Host: "192.0.2.1", Port: 5060, Transport: "udp", ProxySets: []string{"nodes"}}}}
	var q nettool.Request
	know(&q, c)
	for _, want := range []string{"198.51.100.7", "198.51.101.0/24", "nodes.example.com"} {
		if !slices.Contains(q.Peers, want) {
			t.Errorf("%s is not a peer: %q", want, q.Peers)
		}
	}
}
