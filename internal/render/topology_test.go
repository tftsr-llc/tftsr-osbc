// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const topoKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func topoConfig() config.Config {
	c := base()
	c.TopologyHiding = &config.TopologyHiding{}
	return c
}

func topoFiles(t *testing.T, c config.Config, key string) Files {
	t.Helper()
	f, err := KamailioWith(c, licenseWith(), Runtime{TopologyKey: key})
	if err != nil {
		t.Fatalf("%v", err)
	}
	return f
}

func TestWithoutATopologySectionNothingOfItIsRendered(t *testing.T) {
	f := topoFiles(t, base(), topoKey)
	for n, s := range f {
		for _, w := range []string{"topoh", "topology", "mask_key", "mask_ip"} {
			if strings.Contains(s, w) {
				t.Errorf("%s has %q", n, w)
			}
		}
	}
	if _, ok := f[TopologyKeyFile]; ok {
		t.Error("a secret file without the section")
	}
}

func TestTopologyHidingLoadsTheModuleWithTheMaskAddressAndTheKeyInAFileOfItsOwn(t *testing.T) {
	c := topoConfig()
	f := topoFiles(t, c, topoKey)
	k := f["kamailio.cfg"]
	for _, w := range []string{
		`loadmodule "topoh.so"`,
		`modparam("topoh", "mask_ip", "` + c.Listen.Address + `")`,
		`modparam("topoh", "mask_callid", 0)`,
		`include_file "` + TopologyKeyFile + `"`,
	} {
		if !strings.Contains(k, w) {
			t.Errorf("the script lacks %q", w)
		}
	}
	if got := f[TopologyKeyFile]; !strings.Contains(got, `modparam("topoh", "mask_key", "`+topoKey+`")`) {
		t.Errorf("the secret file: %q", got)
	}
	for n, s := range f {
		if n != TopologyKeyFile && strings.Contains(s, topoKey) {
			t.Errorf("the key is in %s", n)
		}
	}
}

// The module is loaded after the ones it works with (tm, rr, dialog): a module that is loaded before the ones it binds to cannot find them.
func TestTheTopologyModuleIsLoadedAfterTheModulesItWorksWith(t *testing.T) {
	k := topoFiles(t, topoConfig(), topoKey)["kamailio.cfg"]
	at := strings.Index(k, `loadmodule "topoh.so"`)
	for _, m := range []string{"tm.so", "rr.so", "dialog.so", "sl.so"} {
		if i := strings.Index(k, `loadmodule "`+m+`"`); i < 0 || i > at {
			t.Errorf("%s is not loaded before topoh.so", m)
		}
	}
}

func TestTheMaskAddressIsTheOneTheConfigurationNames(t *testing.T) {
	c := topoConfig()
	c.Listen.Addresses = []string{"192.0.2.77"}
	for i := range c.Trunks {
		c.Trunks[i].Host = "198.51.100." + string(rune('1'+i)) // with several listen addresses a trunk is an address
	}
	c.TopologyHiding.MaskAddress = "192.0.2.77"
	k := topoFiles(t, c, topoKey)["kamailio.cfg"]
	if !strings.Contains(k, `modparam("topoh", "mask_ip", "192.0.2.77")`) {
		t.Error("the chosen mask address is not used")
	}
}

func TestTopologyHidingIsNotRenderedWithoutAGoodKey(t *testing.T) {
	for name, key := range map[string]string{
		"missing":   "",
		"short":     "0123456789abcdef",
		"not hex":   strings.Repeat("g", 64),
		"upper":     strings.ToUpper(topoKey),
		"quote":     topoKey[:62] + `a"`,
		"newline":   topoKey[:62] + "a\n",
		"dollar":    topoKey[:62] + "$(",
		"too long":  topoKey + "00",
		"backslash": topoKey[:62] + `\a`,
	} {
		f, err := KamailioWith(topoConfig(), licenseWith(), Runtime{TopologyKey: key})
		if !errors.Is(err, ErrTopologyKey) || f != nil {
			t.Errorf("%s: %v, files %v", name, err, f != nil)
		}
	}
	// a configuration that does not hide the topology is not refused for lacking a key
	if _, err := KamailioWith(base(), licenseWith(), Runtime{}); err != nil {
		t.Errorf("without the section: %v", err)
	}
}

func TestTopologyHidingRendersTheSameEveryTime(t *testing.T) {
	a, b := topoFiles(t, topoConfig(), topoKey), topoFiles(t, topoConfig(), topoKey)
	for n := range a {
		if a[n] != b[n] {
			t.Errorf("%s differs", n)
		}
	}
}

// The module masks the three headers at the network layer, before the script reads a message and after it has written one: the script must not edit
// them itself, or the two would work against each other. The edits there are: the Contact of a 3xx that is refused (BlockRedirects) is taken off, the header
// is gone and there is nothing to mask; the Record-Route of an in-dialog request is dropped; and a Contact that is more than one is cut to the first (the tests after).
func TestTheScriptDoesNotEditTheMaskedHeaders(t *testing.T) {
	c := topoConfig()
	c.Routing = nil
	k := topoFiles(t, c, topoKey)["kamailio.cfg"]
	for _, w := range []string{`remove_hf("Via`, `append_hf("Via`, `append_hf("Record-Route`, `insert_hf("Via`, `insert_hf("Contact`} {
		if strings.Contains(k, w) {
			t.Errorf("the script has %q", w)
		}
	}
	// the Contact: a refused redirect's is taken off, and route[TOPO_ONE_CONTACT] cuts a Contact that is more than one to the first (and nothing else does)
	if n := strings.Count(k, `remove_hf("Contact")`); n != 2 {
		t.Errorf("the script removes a Contact in %d places, the two known are the refused redirect and the cut", n)
	}
	if n := strings.Count(k, `append_hf("Contact`); n != 1 {
		t.Errorf("the script adds a Contact in %d places, the one known is the cut", n)
	}
}

// A Record-Route on a request inside the dialog is not masked by the module (it masks the lines of the request that makes the dialog), and the route set is not
// changed by it (RFC 3261, 12.2): the SBC drops it from the in-dialog requests it relays, or a proxy that adds one would show its address to the far side.
func TestInDialogRequestsLoseTheirRecordRouteWhileTheTopologyIsHidden(t *testing.T) {
	const drop = "remove_hf(\"Route\");\n\t\t\t# Topology hiding"
	if k := topoFiles(t, topoConfig(), topoKey)["kamailio.cfg"]; !strings.Contains(k, drop) || strings.Count(k, `remove_hf("Record-Route")`) != 1 {
		t.Errorf("the in-dialog path does not drop the Record-Route (count %d)", strings.Count(k, `remove_hf("Record-Route")`))
	}
	if k := topoFiles(t, base(), "")["kamailio.cfg"]; strings.Contains(k, `remove_hf("Record-Route")`) {
		t.Error("without the section the script edits the Record-Route")
	}
}

// An IPv6 address is written in brackets where the module builds a URI of it: without them the module cannot read its own setting and Kamailio does not start.
func TestAnIPv6MaskAddressIsWrittenInBrackets(t *testing.T) {
	c := topoConfig()
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11", "2001:db8::11"}
	for i := range c.Trunks {
		c.Trunks[i].Host = "198.51.100." + string(rune('1'+i))
	}
	c.TopologyHiding.MaskAddress = "2001:db8::10"
	k := topoFiles(t, c, topoKey)["kamailio.cfg"]
	if !strings.Contains(k, `modparam("topoh", "mask_ip", "[2001:db8::10]")`) {
		t.Errorf("the address is not in brackets: %s", grepLine(k, "mask_ip"))
	}
}

func grepLine(s, w string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, w) {
			return l
		}
	}
	return ""
}

func TestTheContactIsCutToTheFirstOnRequestsAndAnswersWhileTheTopologyIsHidden(t *testing.T) {
	k := topoFiles(t, topoConfig(), topoKey)["kamailio.cfg"]
	if !strings.Contains(k, "route[TOPO_ONE_CONTACT] {") {
		t.Fatal("no route that cuts the Contact")
	}
	reply := k[strings.Index(k, "onreply_route[MEDIA_REPLY] {"):]
	if i := strings.Index(reply, "route(TOPO_ONE_CONTACT);"); i < 0 || i > 400 {
		t.Error("an answer's Contact is not cut at the start of its reply route")
	}
	dlg := k[strings.Index(k, "remove_hf(\"Route\");\n\t\t\t# Topology hiding"):]
	if i := strings.Index(dlg, "route(TOPO_ONE_CONTACT);"); i < 0 || i > 600 {
		t.Error("a request of the dialog does not have its Contact cut")
	}
	off := topoFiles(t, base(), "")["kamailio.cfg"]
	if strings.Contains(off, "TOPO_ONE_CONTACT") {
		t.Error("without the section the script has the route")
	}
}
