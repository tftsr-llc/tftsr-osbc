// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"strings"
	"testing"
)

func TestAnMSRPURIIsParsed(t *testing.T) {
	cases := []struct {
		in     string
		secure bool
		host   string
		port   int
		sid    string
	}{
		{"msrp://caller.example:7777/c1;tcp", false, "caller.example", 7777, "c1"},
		{"msrps://sbc.example:2855/Ab-9.z+%=;tcp", true, "sbc.example", 2855, "Ab-9.z+%="},
		{"msrp://192.0.2.7:2855/s;tcp", false, "192.0.2.7", 2855, "s"},
		{"msrp://[2001:db8::1]:2855/s;tcp", false, "2001:db8::1", 2855, "s"},
		{"msrp://192.0.2.7/s;tcp", false, "192.0.2.7", 2855, "s"}, // no port: the default
	}
	for _, c := range cases {
		u, err := ParseURI(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if u.Secure != c.secure || u.Host != c.host || u.Port != c.port || u.Session != c.sid {
			t.Fatalf("%s: %+v", c.in, u)
		}
	}
}

func TestAnMSRPURIIsWrittenAsItIsMeant(t *testing.T) {
	for _, in := range []string{
		"msrp://caller.example:7777/c1;tcp",
		"msrps://sbc.example:2855/s1;tcp",
		"msrp://[2001:db8::1]:2855/s;tcp",
	} {
		u, err := ParseURI(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.String(); got != in {
			t.Fatalf("%s written as %s", in, got)
		}
	}
	u, _ := ParseURI("msrp://192.0.2.7/s;tcp")
	if got := u.String(); got != "msrp://192.0.2.7:2855/s;tcp" {
		t.Fatalf("a missing port is written: %s", got)
	}
}

func TestAnMSRPURIThatIsNotOneIsRefused(t *testing.T) {
	bad := []string{
		"",
		"http://a:1/s;tcp",
		"msrp:/a:1/s;tcp",
		"msrp://:1/s;tcp",
		"msrp://a:0/s;tcp",
		"msrp://a:65536/s;tcp",
		"msrp://a:x/s;tcp",
		"msrp://user@a:1/s;tcp",
		"msrp://a:1;tcp",
		"msrp://a:1/;tcp",
		"msrp://a:1/s",
		"msrp://a:1/s;udp",
		"msrp://a:1/s;tcp;x=y",
		"msrp://a:1/s s;tcp",
		"msrp://a b:1/s;tcp",
		"msrp://a:1/s\r\n;tcp",
		"msrp://[2001:db8::1:2855/s;tcp",
		"msrp://a:1/" + strings.Repeat("x", 33) + ";tcp",
		"msrp://" + strings.Repeat("a", 300) + ":1/s;tcp",
		"msrp://a:1/s;tcp#frag",
		"msrp://a:1/s?q;tcp",
		"msrp://a/b:1/s;tcp",
		"msrp://2001:db8::1:2855/s;tcp",
		"msrp://[fe80::1%25eth0]:2855/s;tcp",
		"msrp://[fe80::1%eth0]:2855/s;tcp",
		"msrp://[192.0.2.1]:2855/s;tcp",
	}
	for _, in := range bad {
		if u, err := ParseURI(in); err == nil {
			t.Errorf("accepted %q: %+v", in, u)
		}
	}
}

func TestAPathIsAListOfURIs(t *testing.T) {
	p, err := ParsePath("msrp://a:1/x;tcp msrps://b:2/y;tcp")
	if err != nil || len(p) != 2 || p[0].Host != "a" || !p[1].Secure {
		t.Fatalf("%v %+v", err, p)
	}
	for _, bad := range []string{"", " ", "msrp://a:1/x;tcp  msrp://b:2/y;tcp", "msrp://a:1/x;tcp junk", strings.Repeat("msrp://a:1/x;tcp ", 9)} {
		if _, err := ParsePath(strings.TrimSpace(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzParseURI(f *testing.F) {
	f.Add("msrp://a:1/s;tcp")
	f.Add("msrps://[::1]:2855/s;tcp")
	f.Fuzz(func(t *testing.T, in string) {
		u, err := ParseURI(in)
		if err != nil {
			return
		}
		again, err := ParseURI(u.String())
		if err != nil || again != u {
			t.Fatalf("round trip of %q: %v %+v %+v", in, err, u, again)
		}
	})
}
