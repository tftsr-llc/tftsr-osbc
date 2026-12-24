// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

func TestARenderedTLSConfigurationPassesKamailioCheck(t *testing.T) {
	out := checkWithKamailio(t, mustRender(t, withTLS()))
	if !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
	// "ok" is not enough: a configuration that leaves TLS switched off still passes -c, with a warning and no TLS listener.
	if strings.Contains(out, "tls support is disabled") {
		t.Errorf("kamailio says TLS is disabled:\n%s", out)
	}
	if !regexp.MustCompile(`tls: 192\.0\.2\.10 \[192\.0\.2\.10\]:5061`).MatchString(out) {
		t.Errorf("the TLS listener is not in kamailio's listener list:\n%s", out)
	}
}

// Proves the check above reads the module line. It does not read tls.cfg (the profiles are parsed when the server
// starts, not by -c): the handshake tests in tls_live_integration_test.go are what vouch for them.
func TestKamailioCheckRejectsAMissingTLSModule(t *testing.T) {
	f := mustRender(t, withTLS())
	f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], `loadmodule "tls.so"`, `loadmodule "tlss.so"`, 1)
	if out, err := runKamailioCheck(t, f); err == nil {
		t.Errorf("kamailio -c accepted a configuration whose TLS module does not exist:\n%s", out)
	}
}

// The directory the key files go in exists in the image, readable only by root and the service's group.
func TestTheImageHasAPrivateTLSDirectory(t *testing.T) {
	out, err := run(60*time.Second, "", nil, "docker", "run", "--rm", "--platform", "linux/amd64", "--entrypoint", "stat", testimage.SBC(), "-c", "%a %U %G", "/etc/osbc/tls")
	if err != nil || strings.TrimSpace(out) != "750 root kamailio" {
		t.Fatalf("/etc/osbc/tls: want 750 root kamailio, got %q (%v)", out, err)
	}
}
