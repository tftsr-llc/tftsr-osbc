// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"regexp"
	"testing"
)

// The numbers of the accounts are in the package, because files and sockets belong to them: each account has its own, and it stays the same. Two branches that add an account
// take the same next number, and a merge does not notice it.
func TestEveryAccountHasItsOwnNumber(t *testing.T) {
	spec := readFile(t, "../osbc/osbc.spec")
	groups, users := map[string]string{}, map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)groupadd --system --gid (\d+) (\S+)$`).FindAllStringSubmatch(spec, -1) {
		if groups[m[1]] != "" {
			t.Errorf("the groups %s and %s have the number %s", groups[m[1]], m[2], m[1])
		}
		groups[m[1]] = m[2]
	}
	for _, m := range regexp.MustCompile(`(?m)useradd --system --uid (\d+) --gid (\d+) .* (\S+)$`).FindAllStringSubmatch(spec, -1) {
		uid, gid, name := m[1], m[2], m[3]
		if users[uid] != "" {
			t.Errorf("the users %s and %s have the number %s", users[uid], name, uid)
		}
		users[uid] = name
		if groups[gid] == "" {
			t.Errorf("%s is in the group %s, which the package does not make", name, gid)
		}
		if g := groups[uid]; g != "" && g != name {
			t.Errorf("the user %s has the number of the group %s", name, g)
		}
	}
	if n := len(regexp.MustCompile(`(?m)useradd --system `).FindAllString(spec, -1)); n < 10 || n != len(users) {
		t.Errorf("%d accounts of services, %d numbers", n, len(users))
	}
	if n := len(regexp.MustCompile(`(?m)groupadd --system `).FindAllString(spec, -1)); n != len(groups) {
		t.Errorf("%d groups of services, %d numbers", n, len(groups))
	}
	for number, name := range map[string]string{"263": "osbc-snmp", "264": "osbc-console"} {
		if users[number] != name || groups[number] != name {
			t.Errorf("%s does not have the number %s: user %q, group %q", name, number, users[number], groups[number])
		}
	}
}
