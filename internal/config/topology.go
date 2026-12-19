// SPDX-License-Identifier: AGPL-3.0-only

package config

import "net"

// TopologyHiding keeps the addresses of the network behind the SBC from the far side of a call (docs/TOPOLOGY.md). The section being present turns it on.
//
// It rewrites three headers, and only those: the Via headers the caller (or a proxy of its network) put on the request, the Record-Route headers, and the
// Contact. The far side then sees the SBC's address in them, with the real value kept in an encoded parameter that only this SBC (and its partner of a pair)
// can read back, so that the answers and the requests of the dialog reach the right place. Nothing else is changed: the NENA headers and parts cross as they
// always do (docs/EMERGENCY.md), and the Call-ID, the From and To and the media are as they were.
type TopologyHiding struct {
	// MaskAddress is the address the rewritten headers carry: one of the addresses the SBC listens on, in the form of the listen section. It is
	// the first of them (listen.address) when it is left out. A request of the dialog reaches the SBC at the address of the Record-Route (the one of the
	// link it came in on); this is the address of the Contact and of the encoded Via lines, which the far side reads and does not send to.
	MaskAddress string `json:"mask_address,omitempty"`
}

// Address is the address of the rewritten headers: MaskAddress in its canonical form, or the first listen address.
func (t *TopologyHiding) Address(l Listen) string {
	if t == nil || t.MaskAddress == "" {
		return CanonicalHost(l.Address)
	}
	return CanonicalHost(t.MaskAddress)
}

func (c Config) validateTopologyHiding() error {
	t := c.TopologyHiding
	if t == nil {
		return nil
	}
	// a redirect that is handed on names a Contact the masking has rewritten, and a new call to it is not a request of a dialog: nothing reads it back
	for _, tr := range c.Trunks {
		if tr.RedirectPolicy() == RedirectsPass {
			return bad("trunk %q passes redirects on, which topology_hiding cannot do: the Contact of a redirect is masked and nothing reads it back (use redirects %q)", tr.Name, RedirectsBlock)
		}
	}
	if t.MaskAddress == "" {
		return nil
	}
	ip := net.ParseIP(t.MaskAddress)
	if ip == nil {
		return bad("topology_hiding mask_address %q is not an IP address", t.MaskAddress)
	}
	for _, a := range c.Listen.All() {
		if a == ip.String() {
			return nil
		}
	}
	return bad("topology_hiding mask_address %q is not one of the addresses the SBC listens on", t.MaskAddress)
}
