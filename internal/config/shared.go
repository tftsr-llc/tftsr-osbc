// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

// The two nodes of a pair (ha.go) do not have the same configuration: each has its own links with their own addresses, its own end of each heartbeat path, and
// the BMC of the other. Everything else is the pair's, and the active node is its owner: it pushes the shared part and the standby keeps it (M4.5). The shared part
// may therefore name only what both nodes have: the virtual addresses (a listener, a trunk's local address or the media addresses of a pair are virtual ones),
// never a node's own address. A document of the shared part has no field for a node's own values, so none can travel by mistake.

// Shared is what the active node owns and the standby keeps: the whole configuration but the node's own parts.
type Shared struct {
	Listen    Listen     `json:"listen"`
	RTPEngine RTPEngine  `json:"rtpengine"`
	Trunks    []Trunk    `json:"trunks"`
	ProxySets []ProxySet `json:"proxy_sets,omitempty"`
	Routes    []Route    `json:"routes"`
	Timers    Timers     `json:"timers"`
	Security  Security   `json:"security"`
	// Classification is the pair's: both nodes admit and refuse alike.
	Classification []ClassificationRule `json:"classification,omitempty"`
	Routing        []RoutingRule        `json:"routing,omitempty"`
	NumberRules    []NumberRule         `json:"number_rules,omitempty"`
	TLSContexts    []TLSContext         `json:"tls_contexts,omitempty"`
	Emergency      *Emergency           `json:"emergency,omitempty"`
	LoST           *LoST                `json:"lost,omitempty"`
	MSRP           *MSRP                `json:"msrp,omitempty"`
	SIPREC         *SIPREC              `json:"siprec,omitempty"`
	I3Logging      *I3Logging           `json:"i3_logging,omitempty"`
	Capture        *Capture             `json:"capture,omitempty"`
	// TopologyHiding is the pair's: both nodes mask with the same address (and the same key, derived from the pair's) and read each other's headers.
	TopologyHiding *TopologyHiding `json:"topology_hiding,omitempty"`
	// HA is the policy of the pair: the part of the section that is the same on both nodes.
	HA *SharedHA `json:"ha,omitempty"`
	// Logging is the pair's: both nodes keep their journals as long.
	Logging *Logging `json:"logging,omitempty"`
	// Monitoring is the pair's: both nodes show the same dashboards.
	Monitoring *Monitoring `json:"monitoring,omitempty"`
	// CDR is the pair's: both nodes keep their records alike.
	CDR *CDR `json:"cdr,omitempty"`
	// SNMP is the pair's: both nodes answer the same monitoring systems, each on its own address. The password files are put on each node.
	SNMP *SNMP `json:"snmp,omitempty"`
}

// SharedHA is the part of the ha section that both nodes have in common.
type SharedHA struct {
	VIPs           []string `json:"vips"`
	ManagementVIP  string   `json:"management_vip,omitempty"`
	Gateway        string   `json:"gateway"`
	OnFenceFailure string   `json:"on_fence_failure"`
	HeartbeatMS    int      `json:"heartbeat_ms,omitempty"`
	DeadMS         int      `json:"dead_ms,omitempty"`
}

// Local is what each node keeps for itself and edits on itself: its links and, in the ha section, who it is, where its heartbeat paths run and how it reaches
// the BMC of the other.
type Local struct {
	Interfaces []Interface `json:"interfaces,omitempty"`
	HA         *LocalHA    `json:"ha,omitempty"`
}

// LocalHA is the part of the ha section that is the node's own.
type LocalHA struct {
	NodeID int      `json:"node_id"`
	Link   HAPath   `json:"link"`
	Second HAPath   `json:"second"`
	Fence  *HAFence `json:"fence,omitempty"`
}

// Split divides a configuration into the parts of the pair and the parts of the node. The results share no memory with c.
func Split(c Config) (Shared, Local, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return Shared{}, Local{}, err
	}
	// each part takes the fields it has (encoding/json leaves the others), and with them a copy of their memory
	var s Shared
	var l Local
	if err := json.Unmarshal(raw, &s); err != nil {
		return Shared{}, Local{}, err
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		return Shared{}, Local{}, err
	}
	return s, l, nil
}

// Join puts the parts back together. The result is not validated (Validate is the caller's: only the node knows its links), but it has an ha section only when
// both parts have one.
func Join(s Shared, l Local) (Config, error) {
	if (s.HA == nil) != (l.HA == nil) {
		return Config{}, errors.New("the shared part and the local part do not agree on whether this node is one of a pair")
	}
	sb, err := json.Marshal(s)
	if err != nil {
		return Config{}, err
	}
	lb, err := json.Marshal(l)
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(sb, &c); err != nil {
		return Config{}, err
	}
	var lc Config
	if err := json.Unmarshal(lb, &lc); err != nil {
		return Config{}, err
	}
	c.Interfaces = lc.Interfaces
	c.HA = nil
	if s.HA != nil {
		// the section is the two halves: each is written out and read into one value, which is also a copy
		var h HA
		for _, part := range []any{s.HA, l.HA} {
			pb, err := json.Marshal(part)
			if err != nil {
				return Config{}, err
			}
			if err := json.Unmarshal(pb, &h); err != nil {
				return Config{}, err
			}
		}
		c.HA = &h
	}
	return c, nil
}

// Digest is the SHA-256 of the canonical form of the shared part: the two nodes compare it to know they hold the same configuration.
func (s Shared) Digest() string {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "" // a Shared always marshals
	}
	sum := sha256.Sum256(append(b, '\n'))
	return hex.EncodeToString(sum[:])
}

// ParseShared decodes a document of the shared part as strictly as Parse does a configuration: a field it does not know (a node's own value among them), a key given
// twice, data after the document and a document over MaxConfigBytes are refused.
func ParseShared(r io.Reader) (Shared, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))
	if err != nil {
		return Shared{}, bad("reading the shared configuration: %v", err)
	}
	if len(raw) > MaxConfigBytes {
		return Shared{}, bad("the shared configuration is larger than %d bytes", MaxConfigBytes)
	}
	if err := checkKeys(raw); err != nil {
		return Shared{}, bad("%v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Shared
	if err := dec.Decode(&s); err != nil {
		return Shared{}, bad("%v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Shared{}, bad("data after the shared configuration")
	}
	return s, nil
}
