// SPDX-License-Identifier: AGPL-3.0-only

// Package mediafw keeps the media firewall's sets of host-name members current and reads its count of dropped packets (docs/NETWORK.md, media closed by default).
// The rules are written by internal/render; what is here is what they and the program that runs on the SBC (cmd/osbc-mediafw) share.
package mediafw

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	// ConfigFile is the generated name of the file of the names to look up (installed as ConfigPath).
	ConfigFile = "media-filter.json"
	ConfigPath = "/etc/osbc-firewall/media-filter.json"
	// NamesDir holds the addresses of the names as nftables statements: the rules include them, so that a load of the rules has them.
	NamesDir = "/etc/osbc-firewall/names.d"
	// Table is the rules' table (render.FirewallTable; a test keeps them equal), Counter their count of dropped media packets.
	Table   = "osbc"
	Counter = "media_dropped"
)

// Config is what the program looks up: the names whose IPv4 and IPv6 addresses the rules let in.
type Config struct {
	Names4 []string `json:"names4,omitempty"`
	Names6 []string `json:"names6,omitempty"`
}

// SetName is the name of the set of one host name's addresses of a family. It does not change with the rest of the configuration.
func SetName(host string, v6 bool) string {
	sum := sha256.Sum256([]byte(strings.ToLower(host)))
	prefix := "h4_"
	if v6 {
		prefix = "h6_"
	}
	return prefix + hex.EncodeToString(sum[:8])
}
