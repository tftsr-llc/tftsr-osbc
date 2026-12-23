// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"strings"
	"testing"
)

// A password for the SNMPv3 agent is checked when it is uploaded: later nobody can look at it, and a mistake that is not seen locks the monitoring system out.
func TestAPasswordForTheAgentIsCheckedWhenItIsUploaded(t *testing.T) {
	r := newRig(t)
	r.env.Areas[AreaSNMP] = t.TempDir()
	put := func(area, content string) Result {
		return r.do(t, Request{Op: OpPut, Area: area, Name: "nms.secret", Content: []byte(content)})
	}
	for _, good := range []string{"twelve chars", "twelve chars\n", "twelve chars\r\n", strings.Repeat("x", 256), "zw\u00f6lf Zeichen"} {
		if res := put(AreaSNMP, good); !res.OK {
			t.Errorf("%q: %+v", good, res)
		}
	}
	for what, bad := range map[string]string{"too short": "eleven char", "too short with its line end": "eleven char\n", "too long": strings.Repeat("x", 257), "a byte order mark": "\ufefftwelve chars", "a space at the end": "twelve chars ",
		"a space before the line end": "twelve chars \n", "a space at the start": " twelve chars", "two lines": "twelve chars\ntwelve chars", "an empty line after it": "twelve chars\n\n", "a tab": "twelve\tchars", "a hard space at the end": "twelve chars\u00a0"} {
		res := put(AreaSNMP, bad)
		if res.OK || strings.Contains(res.Error, "twelve") || strings.Contains(res.Error, "eleven") {
			t.Errorf("%s: %+v", what, res)
		}
	}
	if res := put(AreaCapture, "short"); !res.OK { // another system's password, which it chose
		t.Errorf("%+v", res)
	}
}
