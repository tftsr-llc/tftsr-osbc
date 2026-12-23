// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"reflect"
	"strings"
	"testing"
)

// reviewedShared are the fields that name a file of the host and hold no secret: the validator takes the path of a .secret file in one directory and nothing else
// (TestSNMPRefused, "a password"), and the file itself is put on each node.
var reviewedShared = map[string]bool{"Shared.SNMP.Users.AuthPasswordFile": true, "Shared.SNMP.Users.PrivPasswordFile": true}

// The replication sends the shared part in the clear (authenticated, not encrypted): no field of it may hold a secret.
func TestSharedHoldsNoSecret(t *testing.T) {
	bad := []string{"password", "secret", "token", "passphrase", "pem", "credential"}
	seen := map[reflect.Type]bool{}
	var walk func(t0 reflect.Type, path string)
	walk = func(t0 reflect.Type, path string) {
		for t0.Kind() == reflect.Pointer || t0.Kind() == reflect.Slice || t0.Kind() == reflect.Array || t0.Kind() == reflect.Map {
			t0 = t0.Elem()
		}
		if t0.Kind() != reflect.Struct || seen[t0] {
			return
		}
		seen[t0] = true
		for i := 0; i < t0.NumField(); i++ {
			f := t0.Field(i)
			name := strings.ToLower(f.Name + " " + f.Tag.Get("json"))
			for _, b := range bad {
				if strings.Contains(name, b) && !reviewedShared[path+"."+f.Name] {
					t.Errorf("%s.%s looks like a secret and is in the shared part", path, f.Name)
				}
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	walk(reflect.TypeOf(Shared{}), "Shared")
}
