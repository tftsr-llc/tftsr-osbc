// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func TestMoreCallsThanARestartBringsBackIsAWarning(t *testing.T) {
	plain := Config{Trunks: []Trunk{{Name: "a"}, {Name: "b"}}}
	heavy := plain
	heavy.TopologyHiding, heavy.I3Logging, heavy.CDR, heavy.LoST, heavy.SIPREC = &TopologyHiding{}, &I3Logging{}, &CDR{}, &LoST{}, &SIPREC{}
	heavy.Trunks = []Trunk{{Name: "a", MediaSecurity: "required"}, {Name: "b"}}
	if p, h := plain.keptCallKB(), heavy.keptCallKB(); p != 30 || h != 73 { // what was measured
		t.Errorf("a plain call takes %d KB and a heavy one %d", p, h)
	}
	capped := func(c Config, a, b int) Config {
		c.Trunks = []Trunk{{Name: "a", MaxCalls: a, MediaSecurity: c.Trunks[0].MediaSecurity}, {Name: "b", MaxCalls: b}}
		return c
	}
	memory := func(c Config, mb int) Config { c.Security.Limits.SharedMemoryMB = mb; return c }
	for name, c := range map[string]struct {
		c        Config
		licensed int
		want     []string // none: no warning
	}{
		"plain, unlimited":                 {plain, -1, nil},
		"plain, a license of 6000":         {plain, 6000, nil},
		"plain, a license of 10000":        {plain, 10000, []string{"about 6990 calls", "the license allows 10000 calls", "shared_memory_mb to 384 "}},
		"heavy, unlimited":                 {heavy, -1, []string{"about 2872 calls", "256 MB", "no limit", "shared_memory_mb to 640 "}},
		"heavy, with the memory it says":   {memory(heavy, 640), -1, nil},
		"heavy, a small license":           {heavy, 500, nil},
		"heavy, trunks with small limits":  {capped(heavy, 1000, 1000), -1, nil},
		"heavy, trunks with large limits":  {capped(heavy, 2000, 3000), -1, []string{"the limits of the trunks allow 5000 calls", "shared_memory_mb to 512 "}},
		"heavy, only one trunk is limited": {capped(heavy, 100, 0), 4000, []string{"the license allows 4000 calls"}},
		"the license is not known":         {heavy, 0, nil},
		"not known, but the trunks are":    {capped(heavy, 2000, 3000), 0, []string{"5000 calls"}},
		"more than there is":               {memory(capped(heavy, 100000, 100000), 8192), -1, nil},
		"more than there is, no license":   {memory(capped(heavy, 100000, 100000), 1024), 0, []string{"8192, the most there is"}},
		"all there is":                     {memory(capped(heavy, 100000, 100000), 8192), 0, []string{"Lower the limits"}},
	} {
		w := c.c.KeptCallsWarning(c.licensed)
		if len(c.want) == 0 {
			if len(w) != 0 {
				t.Errorf("%s: %v", name, w)
			}
			continue
		}
		if len(w) != 1 || w[0].Level != LevelWarning || w[0].Code != WarnKeptCallsMemory {
			t.Errorf("%s: %v", name, w)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(w[0].String(), want) {
				t.Errorf("%s: no %q in %s", name, want, w[0])
			}
		}
	}
}
