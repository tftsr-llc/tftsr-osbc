// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// lostConfig is a valid configuration with LoST routing: the emergency class, one server over HTTPS and a URI for each trunk.
func lostConfig() Config {
	c := valid()
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	c.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, TLSContext: "carrier-ca", DefaultTrunk: "carrier-a"}
	c.Trunks[0].LoSTURIs = []string{"sip:psap-a@esrp.example.com"}
	c.Trunks[1].LoSTURIs = []string{"sips:psap-b@esrp.example.com:5061;transport=tls"}
	return c
}

func many(n int, format string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return out
}

func TestLoSTAccepted(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"as it is":           func(*Config) {},
		"no trunk has a URI": func(c *Config) { c.Trunks[0].LoSTURIs, c.Trunks[1].LoSTURIs = nil, nil },
		"the most servers":   func(c *Config) { c.LoST.Servers = many(MaxLoSTServers, "https://ecrf%d.example.com/lost") },
		"address and port":   func(c *Config) { c.LoST.Servers = []string{"https://192.0.2.50:3100/lost"} },
		"IPv6 and no path":   func(c *Config) { c.LoST.Servers = []string{"https://[2001:db8::50]:8443"} },
		"http when asked": func(c *Config) {
			c.LoST = &LoST{Servers: []string{"http://192.0.2.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "pbx"}
		},
		"http and https": func(c *Config) {
			c.LoST.InsecureHTTP, c.LoST.Servers = true, []string{"https://a.example.com/", "http://b.example.com/"}
		},
		"a service":           func(c *Config) { c.LoST.Service = "urn:service:sos" },
		"a test sub-service":  func(c *Config) { c.LoST.Service = "urn:service:test.sos.police" },
		"lowest timeout":      func(c *Config) { c.LoST.TimeoutMS = MinLoSTTimeoutMS },
		"highest timeout":     func(c *Config) { c.LoST.TimeoutMS = MaxLoSTTimeoutMS },
		"shortest cache":      func(c *Config) { c.LoST.MaxCacheSeconds = 1 },
		"longest cache":       func(c *Config) { c.LoST.MaxCacheSeconds = MaxLoSTCacheSeconds },
		"keep the URN":        func(c *Config) { c.Trunks[0].EmergencyRequestURI = EmergencyURIKeep },
		"rewrite":             func(c *Config) { c.Trunks[0].EmergencyRequestURI = EmergencyURIRewrite },
		"the most URIs":       func(c *Config) { c.Trunks[0].LoSTURIs = many(MaxLoSTURIs, "sip:p%d@esrp.example.com") },
		"URI without a user":  func(c *Config) { c.Trunks[0].LoSTURIs = []string{"sip:esrp.example.com"} },
		"URI with IPv6":       func(c *Config) { c.Trunks[0].LoSTURIs = []string{"sip:911@[2001:db8::5]:5060;lr"} },
		"user case differs":   func(c *Config) { c.Trunks[0].LoSTURIs = []string{"sip:A@esrp.example.com", "sip:a@esrp.example.com"} },
		"sip and sips differ": func(c *Config) { c.Trunks[0].LoSTURIs = []string{"sip:x@esrp.example.com", "sips:x@esrp.example.com"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := lostConfig()
			mut(&c)
			if err := c.Validate(); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

// Each refusal names what is wrong: want is a part of the message.
func TestLoSTRefused(t *testing.T) {
	server := func(s string) func(*Config) { return func(c *Config) { c.LoST.Servers = []string{s} } }
	uri := func(s string) func(*Config) { return func(c *Config) { c.Trunks[0].LoSTURIs = []string{s} } }
	type tc struct {
		mut  func(*Config)
		want string
	}
	cases := map[string]tc{
		"server twice, trailing slash": {func(c *Config) {
			c.LoST.Servers = []string{"https://ecrf.example.com/lost", "https://ecrf.example.com/lost/"}
		}, "twice"},
		"no emergency class": {func(c *Config) { c.Emergency = nil }, "emergency"},
		"no servers":         {func(c *Config) { c.LoST.Servers = nil }, "servers"},
		"too many servers":   {func(c *Config) { c.LoST.Servers = many(MaxLoSTServers+1, "https://e%d.example.com/") }, "servers"},
		"server twice": {func(c *Config) {
			c.LoST.Servers = []string{"https://ecrf.example.com", "https://ECRF.example.com:443/"}
		}, "twice"},
		"http not asked":    {server("http://ecrf.example.com/lost"), "insecure_http"},
		"no default trunk":  {func(c *Config) { c.LoST.DefaultTrunk = "" }, "default_trunk"},
		"unknown default":   {func(c *Config) { c.LoST.DefaultTrunk = "nowhere" }, "default_trunk"},
		"timeout too low":   {func(c *Config) { c.LoST.TimeoutMS = MinLoSTTimeoutMS - 1 }, "timeout_ms"},
		"timeout too high":  {func(c *Config) { c.LoST.TimeoutMS = MaxLoSTTimeoutMS + 1 }, "timeout_ms"},
		"negative timeout":  {func(c *Config) { c.LoST.TimeoutMS = -1 }, "timeout_ms"},
		"cache too long":    {func(c *Config) { c.LoST.MaxCacheSeconds = MaxLoSTCacheSeconds + 1 }, "max_cache_seconds"},
		"negative cache":    {func(c *Config) { c.LoST.MaxCacheSeconds = -1 }, "max_cache_seconds"},
		"https, no context": {func(c *Config) { c.LoST.TLSContext = "" }, "tls_context"},
		"unknown context":   {func(c *Config) { c.LoST.TLSContext = "nope" }, "tls context"},
		"context without CA": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "bare"})
			c.LoST.TLSContext = "bare"
		}, "ca_file"},
		"context and only http": {func(c *Config) {
			c.LoST.InsecureHTTP, c.LoST.Servers = true, []string{"http://ecrf.example.com/"}
		}, "tls_context"},
		"too many URIs": {func(c *Config) { c.Trunks[0].LoSTURIs = many(MaxLoSTURIs+1, "sip:p%d@esrp.example.com") }, "lost_uris"},
		"URI twice on one trunk": {func(c *Config) {
			c.Trunks[0].LoSTURIs = []string{"sip:x@esrp.example.com", "sip:x@ESRP.example.com"}
		}, "already"},
		"URI on two trunks": {func(c *Config) { c.Trunks[1].LoSTURIs = []string{"sip:psap-a@ESRP.EXAMPLE.COM"} }, "already"},
		"same URI, parameters reordered": {func(c *Config) {
			c.Trunks[0].LoSTURIs = []string{"sip:x@esrp.example.com;a=1;b=2"}
			c.Trunks[1].LoSTURIs = []string{"sip:x@esrp.example.com;B=2;a=1"}
		}, "already"},
		"same URI, IPv6 forms": {func(c *Config) {
			c.Trunks[0].LoSTURIs = []string{"sip:[2001:db8::5]"}
			c.Trunks[1].LoSTURIs = []string{"sip:[2001:DB8:0::5]"}
		}, "already"},
		"request URI enum":       {func(c *Config) { c.Trunks[0].EmergencyRequestURI = "sip911" }, "emergency_request_uri"},
		"lost_uris without lost": {func(c *Config) { c.LoST = nil }, "lost section"},
		"request URI without lost": {func(c *Config) {
			c.LoST, c.Trunks[0].LoSTURIs, c.Trunks[1].LoSTURIs = nil, nil, nil
			c.Trunks[0].EmergencyRequestURI = EmergencyURIKeep
		}, "lost section"},
	}
	for name, s := range map[string]string{ //nolint:gosec // refused values, credentials among them
		"empty": "", "no scheme": "ecrf.example.com/lost", "other scheme": "ftp://ecrf.example.com/", "upper-case scheme": "HTTPS://ecrf.example.com/",
		"userinfo": "https://user:pw@ecrf.example.com/", "empty userinfo": "https://@ecrf.example.com/", "query": "https://ecrf.example.com/lost?a=1",
		"empty query": "https://ecrf.example.com/lost?", "fragment": "https://ecrf.example.com/lost#x", "empty fragment": "https://ecrf.example.com/lost#",
		"no host": "https:///lost", "empty port": "https://ecrf.example.com:/lost", "port zero": "https://ecrf.example.com:0/",
		"port too high": "https://ecrf.example.com:65536/", "loopback": "https://127.0.0.1/", "loopback name": "https://localhost/",
		"unspecified": "https://0.0.0.0/", "multicast": "https://224.0.0.1/", "link local": "https://169.254.169.254/", "number host": "https://2130706433/",
		"IPv6 loopback": "https://[::1]/", "IPv6 zone": "https://[fe80::1%25eth0]/", "unbracketed IPv6": "https://2001:db8::1/",
		"name in brackets": "https://[ecrf.example.com]/", "space": "https://ecrf.example.com/a b", "newline": "https://ecrf.example.com/\n",
		"quote": `https://ecrf.example.com/"`, "backslash": `https://ecrf.example.com/\`, "escape": "https://ecrf.example.com/%41",
		"too long":    "https://ecrf.example.com/" + strings.Repeat("a", MaxLoSTServerURL),
		"dot segment": "https://ecrf.example.com/x/../lost", "single dot": "https://ecrf.example.com/./lost", "empty segment": "https://ecrf.example.com//lost",
		"metadata over IPv6": "https://[fd00:ec2::254]/", "metadata Alibaba": "https://100.100.100.200/", "metadata Azure": "https://168.63.129.16/",
		"metadata name": "https://Metadata.Google.Internal/",
	} {
		cases["server "+name] = tc{server(s), "server"}
	}
	for name, s := range map[string]string{ //nolint:gosec // refused values, credentials among them
		"empty": "", "no scheme": "psap@esrp.example.com", "tel": "tel:911", "urn": "urn:service:sos", "upper-case scheme": "SIP:x@esrp.example.com",
		"password": "sip:u:pw@esrp.example.com", "headers": "sip:x@esrp.example.com?Route=a", "no host": "sip:x@", "empty user": "sip:@esrp.example.com",
		"two at": "sip:a@b@esrp.example.com", "port": "sip:x@esrp.example.com:70000", "port zero": "sip:x@esrp.example.com:0",
		"empty param": "sip:x@esrp.example.com;", "space": "sip:x @esrp.example.com", "angle": "<sip:x@esrp.example.com>",
		"newline": "sip:x@esrp.example.com\r\nVia: a", "quote": `sip:"x"@esrp.example.com`, "escape": "sip:%41@esrp.example.com",
		"number host": "sip:x@2130706433", "repeated param": "sip:x@esrp.example.com;lr;LR",
		"too long": "sip:" + strings.Repeat("a", MaxLoSTURILen) + "@esrp.example.com",
	} {
		cases["uri "+name] = tc{uri(s), "lost_uris"}
	}
	for name, s := range map[string]string{
		"not a URN": "sos", "other namespace": "urn:ietf:sos", "no label": "urn:service:", "upper case": "urn:service:SOS",
		"empty label": "urn:service:sos..police", "trailing dot": "urn:service:sos.", "leading hyphen": "urn:service:-sos",
		"space": "urn:service:sos police", "markup": "urn:service:sos<", "newline": "urn:service:sos\n",
		"too long": "urn:service:sos" + strings.Repeat(".a", MaxLoSTServiceLen),
	} {
		cases["service "+name] = tc{func(c *Config) { c.LoST.Service = s }, "service"}
	}
	for name, k := range cases {
		t.Run(name, func(t *testing.T) {
			c := lostConfig()
			k.mut(&c)
			err := c.Validate()
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate = %v, want ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), k.want) {
				t.Fatalf("%q does not say %q", err, k.want)
			}
		})
	}
}

// A refused server address is not repeated in the message: it may hold a password that would then reach logs and the audit record.
func TestLoSTErrorsDoNotRepeatCredentials(t *testing.T) {
	c := lostConfig()
	c.LoST.Servers = []string{"https://user:hunter2@ecrf.example.com/"}
	err := c.Validate()
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
	c = lostConfig()
	c.Trunks[0].LoSTURIs = []string{"sip:u:hunter2@esrp.example.com"}
	err = c.Validate()
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
}

func TestLoSTDefaults(t *testing.T) {
	var l LoST
	if l.Timeout() != 800*time.Millisecond || l.MaxCache() != time.Hour {
		t.Fatalf("timeout %v cache %v", l.Timeout(), l.MaxCache())
	}
	l.TimeoutMS, l.MaxCacheSeconds = 500, 60
	if l.Timeout() != 500*time.Millisecond || l.MaxCache() != time.Minute {
		t.Fatalf("timeout %v cache %v", l.Timeout(), l.MaxCache())
	}
}

// The fields are read by the strict parser and are not written when they are not set, so a configuration without LoST is stored as it was.
func TestLoSTInTheDocument(t *testing.T) {
	b, err := json.Marshal(lostConfig())
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(strings.NewReader(string(b)))
	if err != nil || c.LoST == nil || len(c.Trunks[0].LoSTURIs) != 1 {
		t.Fatalf("%v %+v", err, c.LoST)
	}
	if _, err := Parse(strings.NewReader(`{"lost":{"server":["x"]}}`)); err == nil {
		t.Error("an unknown field in lost was accepted")
	}
	plain, err := json.Marshal(valid())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"lost"`, "lost_uris", "emergency_request_uri"} {
		if strings.Contains(string(plain), k) {
			t.Errorf("a configuration without LoST writes %s", k)
		}
	}
}

// LoST routing is the pair's: the standby gets it with the shared part.
func TestLoSTIsPartOfTheSharedConfiguration(t *testing.T) {
	c := withHA()
	c.LoST = &LoST{Servers: []string{"https://ecrf.example.com/"}, DefaultTrunk: "a"}
	s, l, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Join(s, l)
	if err != nil || got.LoST == nil || got.LoST.DefaultTrunk != "a" {
		t.Fatalf("%v: the lost section did not come back: %+v", err, got.LoST)
	}
}

// A LoST query holds a worker of its own group for as long as it takes: how many there are decides how many calls can be waiting for an answer.
func TestLoSTWorkers(t *testing.T) {
	if n := (LoST{}).WorkerCount(); n != DefaultLoSTWorkers || DefaultLoSTWorkers != 16 {
		t.Errorf("default %d", n)
	}
	for n, ok := range map[int]bool{1: true, 8: true, MaxLoSTWorkers: true, -1: false, MaxLoSTWorkers + 1: false} {
		c := lostConfig()
		c.LoST.Workers = n
		err := c.Validate()
		if (err == nil) != ok {
			t.Errorf("workers %d: %v", n, err)
		}
		if ok && c.LoST.WorkerCount() != n {
			t.Errorf("workers %d: %d", n, c.LoST.WorkerCount())
		}
		if !ok && err != nil && !strings.Contains(err.Error(), "workers") {
			t.Errorf("workers %d: %v", n, err)
		}
	}
}

func TestLoSTDereferenceHosts(t *testing.T) {
	for name, hosts := range map[string][]string{
		"a host":          {"lis.example.com:443"},
		"an address":      {"192.0.2.60:8443"},
		"IPv6":            {"[2001:db8::60]:443"},
		"the most hosts":  many(MaxLoSTDereferenceHosts, "lis%d.example.com:443"),
		"case is ignored": {"LIS.example.com:443", "other.example.com:443"},
	} {
		t.Run("accepted "+name, func(t *testing.T) {
			c := lostConfig()
			c.LoST.DereferenceHosts = hosts
			if err := c.Validate(); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
	for name, tc := range map[string]struct {
		hosts []string
		mut   func(*Config)
		want  string
	}{
		"no port":         {hosts: []string{"lis.example.com"}, want: "dereference_hosts"},
		"port zero":       {hosts: []string{"lis.example.com:0"}, want: "dereference_hosts"},
		"port too large":  {hosts: []string{"lis.example.com:70000"}, want: "dereference_hosts"},
		"port with zeros": {hosts: []string{"lis.example.com:0443"}, want: "dereference_hosts"},
		"a URL":           {hosts: []string{"https://lis.example.com:443"}, want: "dereference_hosts"},
		"a path":          {hosts: []string{"lis.example.com:443/loc"}, want: "dereference_hosts"},
		"a wildcard":      {hosts: []string{"*.example.com:443"}, want: "dereference_hosts"},
		"credentials":     {hosts: []string{"user@lis.example.com:443"}, want: "dereference_hosts"},
		"this host":       {hosts: []string{"localhost:443"}, want: "dereference_hosts"},
		"loopback":        {hosts: []string{"127.0.0.1:443"}, want: "dereference_hosts"},
		"link-local":      {hosts: []string{"169.254.169.254:80"}, want: "dereference_hosts"},
		"a metadata name": {hosts: []string{"metadata.google.internal:443"}, want: "dereference_hosts"},
		"twice":           {hosts: []string{"lis.example.com:443", "LIS.example.com:443"}, want: "twice"},
		"too many":        {hosts: many(MaxLoSTDereferenceHosts+1, "lis%d.example.com:443"), want: "dereference_hosts"},
		"no CA to verify": {hosts: []string{"lis.example.com:443"}, mut: func(c *Config) { c.LoST.TLSContext = "" }, want: "tls_context"},
		"http only server": {hosts: []string{"lis.example.com:443"}, mut: func(c *Config) {
			c.LoST.Servers, c.LoST.InsecureHTTP, c.LoST.TLSContext = []string{"http://192.0.2.50/lost"}, true, ""
		}, want: "tls_context"},
	} {
		t.Run("refused "+name, func(t *testing.T) {
			c := lostConfig()
			c.LoST.DereferenceHosts = tc.hosts
			if tc.mut != nil {
				tc.mut(&c)
			}
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a refusal that names %q", err, tc.want)
			}
		})
	}
}
