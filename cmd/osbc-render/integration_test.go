//go:build integration

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// What osbc-render installs must be what the real Kamailio loads: run the command into a temporary root and
// mount its etc/kamailio where the generated kamailio.cfg expects it. Needs `make sbc-image`.
func TestInstalledFilesPassTheRealKamailioCheck(t *testing.T) {
	// Not t.TempDir(): a VM-backed Docker (Colima, Docker Desktop) shares only the home directory.
	root, err := os.MkdirTemp(".", "osbc-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if root, err = filepath.Abs(root); err != nil {
		t.Fatal(err)
	}
	cfg := `{
  "listen": {"address": "192.0.2.10", "udp_port": 5060, "tcp_port": 5060},
  "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": ["127.0.0.1"]},
  "trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp"},
             {"name": "pbx", "host": "pbx.example.com", "port": 5070, "transport": "tcp"}],
  "routes": [{"name": "us", "prefix": "1", "trunk": "carrier-a"}, {"name": "pbx", "prefix": "2", "trunk": "pbx"}],
  "security": {"allowed_sources": ["10.0.0.0/8", "198.51.100.7", "psap.example.org"]}
}`
	if code, _, errs := run1(t, "", "-config", cfgFile(t, cfg), "-root", root); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none", "--cap-drop=ALL", "--read-only", //nolint:gosec // constants and a test temp dir
		"-v", filepath.Join(root, "etc/kamailio")+":/etc/kamailio:ro", "osbc-sbc:dev",
		"kamailio", "-c", "-f", "/etc/kamailio/kamailio.cfg").CombinedOutput()
	if err != nil {
		t.Fatalf("kamailio -c rejected the installed files: %v\n%s", err, out)
	}
	// A second run changes nothing, so a reload is not needed.
	if _, out, _ := run1(t, "", "-config", cfgFile(t, cfg), "-root", root); out != "no change\n" {
		t.Errorf("second run output %q, want no change", out)
	}
}
