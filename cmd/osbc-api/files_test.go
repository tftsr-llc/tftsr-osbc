// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
	"github.com/tftsr-llc/tftsr-osbc/internal/sso"
)

func TestFileRoutesExistOnlyWhereTheHelperHasASpool(t *testing.T) {
	if filesClientOf("") != nil || filesClientOf(filepath.Join(t.TempDir(), "absent")) != nil {
		t.Error("no spool: no file routes (and the interface must be a real nil)")
	}
	if filesClientOf(t.TempDir()) == nil {
		t.Error("a spool that exists")
	}
}

type uuidHelper struct {
	res filesweb.Result
	err error
	op  string
}

func (h *uuidHelper) Do(r filesweb.Request) (filesweb.Result, error) {
	h.op = r.Op
	return h.res, h.err
}

func TestTheStoreAsksTheFileHelperWhatMachineThisIs(t *testing.T) {
	if ownUUIDOf(nil) != nil {
		t.Error("no helper: nobody to ask")
	}
	h := &uuidHelper{res: filesweb.Result{OK: true, UUID: "u"}}
	if got, err := ownUUIDOf(h)(); err != nil || got != "u" || h.op != filesweb.OpSystemUUID {
		t.Errorf("%q %v %q", got, err, h.op)
	}
	for _, h := range []*uuidHelper{{res: filesweb.Result{Error: "no"}}, {err: filesweb.ErrNoAnswer}} {
		if _, err := ownUUIDOf(h)(); err == nil {
			t.Error("no answer is no UUID")
		}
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

func TestNamesPathFindsAFileTheSingleSignOnSettingsUse(t *testing.T) {
	s := sso.Settings{OIDC: sso.OIDCSettings{ClientSecretFile: "/etc/osbc-api/sso/oidc-client"}, LDAP: sso.LDAPSettings{CAFile: "/etc/osbc-api/sso/ca.pem"}} //nolint:gosec // a path in a test
	in := inUseAny(func() []any { return []any{s} })
	if !in("/etc/osbc-api/sso/oidc-client") || !in("/etc/osbc-api/sso/ca.pem") || in("/etc/osbc-api/sso/other") {
		t.Error("the files of the settings")
	}
	c := config.Config{Capture: &config.Capture{Feeds: []config.CaptureFeed{{Name: "a", AuthKeyFile: "/etc/osbc-capture/ops.secret"}}}}
	if !namesPath("/etc/osbc-capture/ops.secret", c) || namesPath("/etc/osbc-capture/x.secret", c) {
		t.Error("the file of a capture feed")
	}
}
