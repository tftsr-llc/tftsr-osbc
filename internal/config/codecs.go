// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strings"
)

// Allowed codec bounds.
const (
	MaxAllowedCodecs = 16
	MaxCodecNameLen  = 32
)

// validCodecName says whether s is a codec's SDP name as the media relay's flags may carry it: letters, digits, dot, dash and underscore. The word "all"
// is the relay's own and is refused, so that a list cannot be turned into "everything".
func validCodecName(s string) bool {
	if s == "" || len(s) > MaxCodecNameLen || strings.EqualFold(s, "all") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// sameCodecs says whether two lists name the same codecs in the same order, without regard to case.
func sameCodecs(a, b []string) bool {
	return slices.EqualFunc(a, b, strings.EqualFold)
}

func (c Config) validateCodecs() error {
	for _, t := range c.Trunks {
		if len(t.AllowedCodecs) > MaxAllowedCodecs {
			return bad("trunk %q: allowed_codecs has at most %d codecs", t.Name, MaxAllowedCodecs)
		}
		for i, n := range t.AllowedCodecs {
			if !validCodecName(n) {
				return bad("trunk %q: allowed_codecs entry %d must be a codec name of at most %d letters, digits, dots, dashes or underscores (not \"all\")", t.Name, i+1, MaxCodecNameLen)
			}
			if slices.ContainsFunc(t.AllowedCodecs[:i], func(o string) bool { return strings.EqualFold(o, n) }) {
				return bad("trunk %q: allowed_codecs lists %q twice", t.Name, n)
			}
		}
	}
	return nil
}
