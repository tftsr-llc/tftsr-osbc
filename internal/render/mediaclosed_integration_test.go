// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// A whole call through the real script and the real relay with the media ports closed by the rules that are rendered for it (the parties and the stranger of
// TestMediaSourceThroughTheSBC, all on the loopback): the listed parties are heard as before, the stranger is heard by nobody and takes over nothing, a party
// that moves to a listed address is followed, and one that turns up at an unlisted address is not heard (the owner's choice: no audio from there).
func TestClosedMediaThroughTheSBC(t *testing.T) {
	var closed config.Config
	s := startSBCConfig(t, func(c *config.Config) {
		c.Trunks[0].MediaNetworks = []string{"127.0.0.3", "127.0.0.4"}
		c.Security.AllowedSources = []string{"127.0.0.1"}
		c.Security.MediaNetworks = []string{"127.0.0.2", "127.0.0.8"}
		closed = *c
	}, nil)
	rules := mediaRules(closed, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil)
	if len(rules) == 0 || !strings.HasSuffix(rules[len(rules)-1], "drop") {
		t.Fatalf("the media address is not closed: %q", rules)
	}
	// the relay's control port is in the range and on the loopback, as the appliance's rules accept it: 127.0.0.1 is let in first; the established flows are
	// accepted as in the rendered chain
	table := "table inet osbc {\n\tcounter media_dropped {\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n" +
		"\t\tct state established,related accept\n\t\tip saddr 127.0.0.1 accept\n\t\t" + strings.Join(rules, "\n\t\t") + "\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(s.dir, "media.nft"), []byte(table), 0o644); err != nil { //nolint:gosec // a test file read by a container
		t.Fatal(err)
	}
	nft := func(args ...string) string {
		out, err := run(60*time.Second, "", nil, "docker", append([]string{"run", "--rm", "--network", "container:" + s.name, "--cap-add", "NET_ADMIN", "-v", s.dir + ":/work", testimage.SBC(), "nft"}, args...)...)
		if err != nil {
			t.Fatalf("nft %v: %v\n%s", args, err, out)
		}
		return out
	}
	nft("-f", "/work/media.nft")

	const want = "first=- early=ce mid=ce resumed=ce moved=ce tmoved=ce roamed=-"
	if got := s.probe("media-source:15551234567"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if out := nft("list", "counter", "inet", "osbc", "media_dropped"); !regexp.MustCompile(`packets [1-9]`).MatchString(out) {
		t.Errorf("nothing was counted:\n%s", out)
	}
}
