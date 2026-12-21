// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestFileRoutesExistOnlyWhereTheHelperHasASpool(t *testing.T) {
	if filesClientOf("") != nil || filesClientOf(filepath.Join(t.TempDir(), "absent")) != nil {
		t.Error("no spool: no file routes (and the interface must be a real nil)")
	}
	if filesClientOf(t.TempDir()) == nil {
		t.Error("a spool that exists")
	}
}

func TestNamesPathFindsAFileAConfigurationUses(t *testing.T) {
	c := config.Config{TLSContexts: []config.TLSContext{{Name: "sip", CertificateFile: "/etc/osbc/tls/sbc.pem", PrivateKeyFile: "/etc/osbc/tls/sbc.key"}}}
	if !namesPath("/etc/osbc/tls/sbc.key", c) {
		t.Error("the key")
	}
	if namesPath("/etc/osbc/tls/other.pem", c) || namesPath("/etc/osbc/tls/sbc", c) {
		t.Error("a path that is only a prefix or is not named")
	}
}
