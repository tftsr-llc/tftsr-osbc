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

// CodecsAlwaysKept are the encodings an allowed_codecs list does not govern: it limits the audio codecs, and what rides beside them (DTMF events, comfort noise,
// redundancy, real-time text, video and its repair streams) crosses as it is. A list of only these would leave no audio codec at all.
var CodecsAlwaysKept = []string{"telephone-event", "CN", "red", "t140", "H264", "H265", "VP8", "VP9", "AV1", "H263", "H263-1998", "H263-2000", "ulpfec", "flexfec", "rtx"}

// IsAlwaysKept says whether n (in any case) is one of CodecsAlwaysKept.
func IsAlwaysKept(n string) bool {
	return slices.ContainsFunc(CodecsAlwaysKept, func(a string) bool { return strings.EqualFold(a, n) })
}

// validCodecName says whether s is a codec's SDP name as the media relay's flags may carry it: letters, digits, dot, dash and underscore. The word "all"
// is the relay's own and is refused, so that a list cannot be turned into "everything".
func validCodecName(s string) bool {
	if s == "" || len(s) > MaxCodecNameLen || strings.EqualFold(s, "all") {
		return false
	}
	// a name starts with a letter: a bare number is a payload type, which the relay would read in its own way
	if (s[0] < 'a' || s[0] > 'z') && (s[0] < 'A' || s[0] > 'Z') {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '-' && r != '_'
	})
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
		if len(t.AllowedCodecs) > 0 && !slices.ContainsFunc(t.AllowedCodecs, func(n string) bool { return !IsAlwaysKept(n) }) {
			return bad("trunk %q: allowed_codecs names no audio codec (telephone-event, CN, red, text and video codecs ride beside audio and do not count), so every call would be refused", t.Name)
		}
	}
	return nil
}
