// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func TestAllowedCodecsOfATrunk(t *testing.T) {
	for name, list := range map[string][]string{
		"the usual two":      {"PCMU", "PCMA"},
		"lower case":         {"pcmu", "pcma", "opus"},
		"a dotted name":      {"G.722"},
		"a name with digits": {"AMR-WB", "G729", "iLBC"},
		"the most":           many(MaxAllowedCodecs, "C%d"),
	} {
		t.Run("accepted "+name, func(t *testing.T) {
			c := valid()
			c.Trunks[0].AllowedCodecs = list
			if err := c.Validate(); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
	for name, tc := range map[string]struct {
		list []string
		want string
	}{
		"an empty name":         {[]string{""}, "allowed_codecs"},
		"too many":              {many(MaxAllowedCodecs+1, "C%d"), "allowed_codecs"},
		"a space":               {[]string{"PCM U"}, "allowed_codecs"},
		"a comma":               {[]string{"PCMU,PCMA"}, "allowed_codecs"},
		"a quote":               {[]string{`PCMU"; exit; "`}, "allowed_codecs"},
		"a slash":               {[]string{"audio/PCMU"}, "allowed_codecs"},
		"the word all":          {[]string{"all"}, "allowed_codecs"},
		"All in other case":     {[]string{"ALL"}, "allowed_codecs"},
		"too long a name":       {[]string{strings.Repeat("A", MaxCodecNameLen+1)}, "allowed_codecs"},
		"twice":                 {[]string{"PCMU", "pcmu"}, "twice"},
		"a control character":   {[]string{"PCMU\n"}, "allowed_codecs"},
		"a name with a unicode": {[]string{"PCMÜ"}, "allowed_codecs"},
		"only digits":           {[]string{"18"}, "allowed_codecs"},
		"only DTMF":             {[]string{"telephone-event"}, "audio codec"},
		"only side codecs":      {[]string{"CN", "h264", "T140"}, "audio codec"},
	} {
		t.Run("refused "+name, func(t *testing.T) {
			c := valid()
			c.Trunks[0].AllowedCodecs = tc.list
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a refusal that names %q", err, tc.want)
			}
		})
	}
}

func TestTrunksOfOneRuleHaveTheSameAllowedCodecs(t *testing.T) {
	c := valid()
	c.Trunks = append(c.Trunks, Trunk{Name: "carrier-b", Host: "203.0.113.6", Port: 5060, Transport: "udp"})
	c.Routing = []RoutingRule{{Name: "us", Prefix: "1", To: []string{"carrier-a", "carrier-b"}}}
	c.Routes = nil
	if err := c.Validate(); err != nil {
		t.Fatalf("a rule with equal trunks was refused: %v", err)
	}
	c.Trunks[0].AllowedCodecs = []string{"PCMU"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "allowed_codecs") {
		t.Fatalf("a call could move to a trunk with other codecs: %v", err)
	}
	c.Trunks[2].AllowedCodecs = []string{"pcmu"}
	if err := c.Validate(); err != nil {
		t.Fatalf("the same list in other case was refused: %v", err)
	}
}
