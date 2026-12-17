// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"errors"
	"strings"
	"testing"
)

const offerSDP = "v=0\r\no=alice 2890844526 2890844526 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n" +
	"m=message 7654 TCP/MSRP *\r\na=accept-types:text/plain message/imdn+xml\r\na=path:msrp://198.51.100.7:7654/iau39soe2843z;tcp\r\na=setup:active\r\n"

func TestParseSDPReadsTheOneStream(t *testing.T) {
	d, err := ParseSDP(offerSDP)
	if err != nil {
		t.Fatal(err)
	}
	if d.SessID != "2890844526" || d.SessVer != "2890844526" || d.Host != "198.51.100.7" || d.Port != 7654 || d.Setup != "active" ||
		len(d.Path) != 1 || d.Path[0].Session != "iau39soe2843z" || d.Path[0].Port != 7654 || strings.Join(d.Types, ",") != "text/plain,message/imdn+xml" {
		t.Fatalf("%+v", d)
	}
}

func TestParseSDPAcceptsTheConnectionAtTheMediaLevelAndIPv6(t *testing.T) {
	doc := "v=0\r\no=- 1 1 IN IP6 2001:db8::7\r\ns=-\r\nt=0 0\r\nm=message 7654 TCP/MSRP *\r\nc=IN IP6 2001:db8::7\r\na=path:msrp://[2001:db8::7]:7654/abc123;tcp\r\na=setup:passive\r\n"
	d, err := ParseSDP(doc)
	if err != nil || d.Host != "2001:db8::7" || d.Setup != "passive" || len(d.Types) != 0 {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestParseSDPRefusals(t *testing.T) {
	head := "v=0\r\no=- 1 1 IN IP4 198.51.100.7\r\ns=-\r\nt=0 0\r\n"
	c := "c=IN IP4 198.51.100.7\r\n"
	m := "m=message 7654 TCP/MSRP *\r\n"
	path := "a=path:msrp://198.51.100.7:7654/abc123;tcp\r\n"
	setup := "a=setup:active\r\n"
	good := head + c + m + path + setup
	if _, err := ParseSDP(good); err != nil {
		t.Fatalf("the base document: %v", err)
	}
	for name, doc := range map[string]string{
		"empty":                          "",
		"no media":                       head + c,
		"two message streams":            good + m + path + setup,
		"an audio stream as well":        good + "m=audio 4000 RTP/AVP 0\r\n",
		"audio only":                     head + c + "m=audio 4000 RTP/AVP 0\r\n",
		"message over RTP":               head + c + "m=message 7654 RTP/AVP 0\r\n" + path + setup,
		"TLS media with a plain path":    head + c + "m=message 7654 TCP/TLS/MSRP *\r\n" + path + setup,
		"plain media with a secure path": head + c + m + "a=path:msrps://198.51.100.7:7654/abc123;tcp\r\n" + setup,
		"port 0":                         head + c + "m=message 0 TCP/MSRP *\r\n" + path + setup,
		"port 70000":                     head + c + "m=message 70000 TCP/MSRP *\r\n" + path + setup,
		"no connection":                  head + m + path + setup,
		"two connections":                head + c + c + m + path + setup,
		"a connection that is a name":    head + "c=IN IP4 example.com\r\n" + m + path + setup,
		"a connection of another family": head + "c=IN IP6 198.51.100.7\r\n" + m + path + setup,
		"a multicast connection":         head + "c=IN IP4 224.0.0.1\r\n" + m + path + setup,
		"no path":                        head + c + m + setup,
		"two paths":                      head + c + m + path + path + setup,
		"a path of two URIs":             head + c + m + "a=path:msrp://198.51.100.7:7654/abc123;tcp msrp://198.51.100.8:7654/def456;tcp\r\n" + setup,
		"a bad path":                     head + c + m + "a=path:http://x/y\r\n" + setup,
		"no setup":                       head + c + m + path,
		"a bad setup":                    head + c + m + path + "a=setup:holdconn\r\n",
		"two setups":                     head + c + m + path + setup + setup,
		"a file selector that is none":   good + "a=file-selector:x\r\n",
		"an unknown attribute":           good + "a=whatever:1\r\n",
		"a bad accept-types":             good + "a=accept-types:text/plain;q=1\r\n",
		"a wildcard type":                good + "a=accept-types:*\r\n",
		"a second origin":                good + "o=- 2 2 IN IP4 198.51.100.7\r\n",
		"no origin":                      strings.Replace(good, "o=- 1 1 IN IP4 198.51.100.7\r\n", "", 1),
		"an origin with a bad id":        strings.Replace(good, "o=- 1 1", "o=- x 1", 1),
		"an encryption key":              good + "k=clear:abc\r\n",
		"a line feed alone":              strings.ReplaceAll(good, "\r\n", "\n"),
		"a NUL":                          good + "a=sendrecv\x00\r\n",
		"a byte above ASCII":             good + "s=\xc3\xa9\r\n",
		"a line without a type":          good + "garbage\r\n",
		"a line too long":                good + "a=accept-types:" + strings.Repeat("a", 2000) + "\r\n",
		"a body too large":               good + strings.Repeat("a=sendrecv\r\n", 2000),
	} {
		if _, err := ParseSDP(doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the refusal of a shape the relay does not carry is told apart from a malformed document
	_, err := ParseSDP(good + "a=whatever:1\r\n")
	if !errors.Is(err, ErrUnsupportedSDP) {
		t.Errorf("an unknown attribute: %v, want ErrUnsupportedSDP", err)
	}
}

func TestParseSDPIgnoresWhatDoesNotMatter(t *testing.T) {
	doc := offerSDP + "a=sendrecv\r\na=accept-wrapped-types:message/cpim\r\na=max-size:100000\r\na=connection:new\r\nb=AS:64\r\nu=http://x\r\ne=a@b\r\n"
	if _, err := ParseSDP(doc); err != nil {
		t.Fatal(err)
	}
}

func TestSDPRenderIsMadeOfTheRelaysOwnValuesOnly(t *testing.T) {
	d, err := ParseSDP(offerSDP)
	if err != nil {
		t.Fatal(err)
	}
	out := d.Render("203.0.113.10", 2855, URI{Host: "203.0.113.10", Port: 2855, Session: "RELAYSESSION"}, "passive", []string{"text/plain"})
	want := "v=0\r\no=- 2890844526 2890844526 IN IP4 203.0.113.10\r\ns=-\r\nc=IN IP4 203.0.113.10\r\nt=0 0\r\nm=message 2855 TCP/MSRP *\r\n" +
		"a=accept-types:text/plain\r\na=path:msrp://203.0.113.10:2855/RELAYSESSION;tcp\r\na=setup:passive\r\n"
	if out != want {
		t.Fatalf("%q\nwant %q", out, want)
	}
	// nothing of the sender's survives: not its address, its port, its path, its user name or its types
	for _, leak := range []string{"198.51.100.7", "7654", "iau39soe2843z", "alice", "imdn"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q is in %q", leak, out)
		}
	}
	// the result is itself a document the parser takes
	if _, err := ParseSDP(out); err != nil {
		t.Errorf("the rendered document: %v", err)
	}
	v6 := d.Render("2001:db8::10", 2855, URI{Host: "2001:db8::10", Port: 2855, Session: "S1"}, "active", nil)
	if !strings.Contains(v6, "IN IP6 2001:db8::10") || !strings.Contains(v6, "a=path:msrp://[2001:db8::10]:2855/S1;tcp") {
		t.Errorf("%q", v6)
	}
	if strings.Contains(v6, "accept-types") {
		t.Errorf("an empty list of types is written: %q", v6)
	}
}

func FuzzParseSDP(f *testing.F) {
	f.Add(offerSDP)
	f.Fuzz(func(t *testing.T, doc string) {
		d, err := ParseSDP(doc)
		if err != nil {
			return
		}
		out := d.Render("203.0.113.10", 2855, URI{Host: "203.0.113.10", Port: 2855, Session: "S1"}, "passive", d.Types)
		if _, err := ParseSDP(out); err != nil {
			t.Fatalf("a document the parser took is rendered into one it refuses: %v\n%q\n%q", err, doc, out)
		}
	})
}

const secureOfferSDP = "v=0\r\no=alice 2890844526 2890844526 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n" +
	"m=message 7654 TCP/TLS/MSRP *\r\na=accept-types:text/plain\r\na=path:msrps://198.51.100.7:7654/iau39soe2843z;tcp\r\na=setup:active\r\n"

func TestParseSDPReadsASecureStream(t *testing.T) {
	d, err := ParseSDP(secureOfferSDP)
	if err != nil || !d.Secure || len(d.Path) != 1 || !d.Path[0].Secure || d.Path[0].Session != "iau39soe2843z" {
		t.Fatalf("%+v %v", d, err)
	}
	if p, err := ParseSDP(offerSDP); err != nil || p.Secure {
		t.Fatalf("a plain stream is secure: %+v %v", p, err)
	}
}

func TestSDPRenderWritesASecureStreamForASecurePath(t *testing.T) {
	d, err := ParseSDP(secureOfferSDP)
	if err != nil {
		t.Fatal(err)
	}
	out := d.Render("203.0.113.10", 2856, URI{Secure: true, Host: "203.0.113.10", Port: 2856, Session: "RELAYSESSION"}, "passive", []string{"text/plain"})
	for _, want := range []string{"m=message 2856 TCP/TLS/MSRP *\r\n", "a=path:msrps://203.0.113.10:2856/RELAYSESSION;tcp\r\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is not in %q", want, out)
		}
	}
	if back, err := ParseSDP(out); err != nil || !back.Secure {
		t.Errorf("the rendered document: %+v %v", back, err)
	}
	// the path decides, not the document the values came from
	plain := d.Render("203.0.113.10", 2855, URI{Host: "203.0.113.10", Port: 2855, Session: "S"}, "passive", nil)
	if !strings.Contains(plain, "TCP/MSRP *") || strings.Contains(plain, "TLS") || strings.Contains(plain, "msrps") {
		t.Errorf("%q", plain)
	}
}

// MSRPS stacks send the fingerprint of their certificate: the relay verifies by authority and address, and passes nothing of it on.
func TestParseSDPIgnoresAFingerprint(t *testing.T) {
	d, err := ParseSDP(secureOfferSDP + "a=fingerprint:SHA-256 AB:CD:EF:01\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if out := d.Render("203.0.113.10", 2856, URI{Secure: true, Host: "203.0.113.10", Port: 2856, Session: "S"}, "passive", nil); strings.Contains(out, "fingerprint") {
		t.Errorf("%q", out)
	}
}

// An offer that had audio beside the text labels its streams (a=mid, a=label): of no use to a relay that rewrites the stream, and not passed on.
func TestParseSDPDropsTheLabelsOfAStream(t *testing.T) {
	d, err := ParseSDP(offerSDP + "a=mid:2\r\na=label:text-1\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if out := d.Render("198.51.100.1", 2855, d.Path[0], "passive", d.Types); strings.Contains(out, "mid") || strings.Contains(out, "label") {
		t.Error(out)
	}
}
