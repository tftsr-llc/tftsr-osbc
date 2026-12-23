// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"errors"
	"testing"
)

func TestTheKeysOfThePairAreThoseOfTheActiveNode(t *testing.T) {
	a, _ := keyStore(t)
	b, _ := keyStore(t)
	on := true
	b.SetStandby(func() bool { return on })
	k, err := a.AddSSHKey(asUser("boss", RoleAdmin), "jane", "desk", testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := a.ExportSSHKeys()
	if err != nil {
		t.Fatal(err)
	}
	if ch, err := b.AdoptSSHKeys(doc); err != nil || !ch {
		t.Fatal(ch, err)
	}
	// the user of this node with that name is another one until the users were taken, so the key opens nothing yet
	if l, _ := b.SSHKeys(System, "jane"); len(l) != 0 {
		t.Error("a key of another person of the same name counts")
	}
	x, err := a.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Adopt(x); err != nil {
		t.Fatal(err)
	}
	if l, _ := b.SSHKeys(System, "jane"); len(l) != 1 || l[0].Fingerprint != k.Fingerprint {
		t.Error("the key did not come with its user", l)
	}
	if ch, err := b.AdoptSSHKeys(doc); err != nil || ch {
		t.Error("the same keys are a change", ch, err)
	}
	if _, err := b.AddSSHKey(System, "jane", "x", testKey(t)); !errors.Is(err, ErrStandby) {
		t.Error("a standby took a key of its own", err)
	}
	for _, bad := range []string{"", "null", `{"version":1,"rev":1,"keys":[],"more":1}`, `{"version":1,"rev":1,"keys":[{"user":"jane","name":"x","key":"command=\"/bin/sh\" ssh-ed25519 AAAA","fingerprint":"SHA256:x"}]}`} {
		if _, err := b.AdoptSSHKeys([]byte(bad)); err == nil {
			t.Errorf("taken: %s", bad)
		}
	}
	on = false
	if _, err := b.AdoptSSHKeys(doc); !errors.Is(err, ErrNotStandby) {
		t.Error("a node that is active took the keys", err)
	}
}
