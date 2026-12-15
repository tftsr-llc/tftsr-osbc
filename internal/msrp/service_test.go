// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"strings"
	"testing"
)

func TestServiceConfigRoundTrip(t *testing.T) {
	in := ServiceConfig{Control: "127.0.0.1:8097", Listen: []string{"192.0.2.10:2855", "[2001:db8::10]:2855"}, MaxSessions: 10, MaxMessageBytes: 4096, ContentTypes: []string{"text/plain"}}
	doc, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseServiceConfig(strings.NewReader(doc))
	if err != nil || out.Control != in.Control || len(out.Listen) != 2 || out.MaxSessions != 10 || out.MaxMessageBytes != 4096 || out.ContentTypes[0] != "text/plain" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestServiceConfigRefusals(t *testing.T) {
	ok := `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"]}`
	if _, err := ParseServiceConfig(strings.NewReader(ok)); err != nil {
		t.Fatalf("the minimal document: %v", err)
	}
	for name, doc := range map[string]string{
		"empty":                           ``,
		"unknown field":                   `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"x":1}`,
		"trailing data":                   ok + `{}`,
		"a duplicate key":                 `{"control":"127.0.0.1:8097","control":"127.0.0.1:8098","listen":["192.0.2.10:2855"]}`,
		"no listen address":               `{"control":"127.0.0.1:8097","listen":[]}`,
		"control not loopback":            `{"control":"192.0.2.1:8097","listen":["192.0.2.10:2855"]}`,
		"control port 0":                  `{"control":"127.0.0.1:0","listen":["192.0.2.10:2855"]}`,
		"a listen name":                   `{"control":"127.0.0.1:8097","listen":["example.com:2855"]}`,
		"a listen without port":           `{"control":"127.0.0.1:8097","listen":["192.0.2.10"]}`,
		"a listen port 0":                 `{"control":"127.0.0.1:8097","listen":["192.0.2.10:0"]}`,
		"a listen on the control":         `{"control":"127.0.0.1:8097","listen":["127.0.0.1:8097"]}`,
		"too many sessions":               `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"max_sessions":100001}`,
		"negative sessions":               `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"max_sessions":-1}`,
		"message too large":               `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"max_message_bytes":1073741825}`,
		"a content type with a parameter": `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"content_types":["text/plain;x=1"]}`,
		"too many addresses":              `{"control":"127.0.0.1:8097","listen":[` + strings.Repeat(`"192.0.2.10:2855",`, 64) + `"192.0.2.10:2855"]}`,
		"control not the fixed one":       `{"control":"[::1]:8097","listen":["192.0.2.10:2855"]}`,
		"control another port":            `{"control":"127.0.0.1:8098","listen":["192.0.2.10:2855"]}`,
		"a duplicate listen":              `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855","192.0.2.10:2855"]}`,
		"an unspecified listen":           `{"control":"127.0.0.1:8097","listen":["0.0.0.0:2855"]}`,
		"a loopback listen":               `{"control":"127.0.0.1:8097","listen":["127.0.0.1:2855"]}`,
		"a zone in a listen":              `{"control":"127.0.0.1:8097","listen":["[fe80::1%eth0]:2855"]}`,
		"a listen on port 8097":           `{"control":"127.0.0.1:8097","listen":["192.0.2.10:8097"]}`,
		"too large":                       `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"],"content_types":["` + strings.Repeat("a", 1<<20) + `"]}`,
	} {
		if _, err := ParseServiceConfig(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The drop-in of the socket unit: one listening socket for each service address, so that the unit holds them and no other local user can take one.
func TestServiceConfigDropIn(t *testing.T) {
	c := ServiceConfig{Control: "127.0.0.1:8097", Listen: []string{"192.0.2.10:2855", "[2001:db8::10]:2855"}}
	got := c.SocketDropIn()
	want := "[Socket]\nListenStream=192.0.2.10:2855\nListenStream=[2001:db8::10]:2855\nFreeBind=yes\n"
	if got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
