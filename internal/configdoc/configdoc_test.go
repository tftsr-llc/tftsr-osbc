// SPDX-License-Identifier: AGPL-3.0-only

package configdoc

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// update rewrites the golden document: only for a deliberate, reviewed change that comes with a new version and a migration. (While version 1 is not
// released, an optional field that is added with omitempty, or a new optional section, is the exception: every document made before it still imports
// unchanged, though an older build refuses the new one's documents as having an unknown section.)
var update = flag.Bool("update", false, "rewrite testdata/v1_full.json")

var fixedNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func sample() config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
		Timers:    config.Timers{RingSeconds: 120, MaxCallSeconds: 7200, NoProgressSeconds: 8, ShutdownWaitSeconds: 600},
	}
}

// full sets every field of the configuration (TestTheFullSampleSetsEveryField keeps it so), so that the golden document and the round trip
// cover each JSON name: renaming one would otherwise refuse the backups that carry it.
func full() config.Config {
	c := sample()
	c.Listen.TLSPort = 5061
	c.Listen.TLSContext = "main"
	c.Listen.Address = "192.0.2.20" // a pair listens on its virtual addresses
	c.Listen.Addresses = []string{"2001:db8::20"}
	c.TLSContexts = []config.TLSContext{{Name: "main", CertificateFile: "/etc/osbc/tls/sbc.crt", PrivateKeyFile: "/etc/osbc/tls/sbc.key", CAFile: "/etc/osbc/tls/ca.pem", MinVersion: "1.2", VerifyClient: "optional", CRLURLs: []string{"http://crl.example.net/ca.crl"}, OCSPURL: "http://ocsp.example.net/", OCSPCertFiles: []string{"/etc/osbc/tls/peer.pem"}},
		{Name: "msrp-relay", CertificateFile: "/etc/osbc/tls/msrp.crt", PrivateKeyFile: "/etc/osbc/tls/msrp.key", CAFile: "/etc/osbc/tls/msrp-callers.pem"},
		{Name: "carrier-msrp", CAFile: "/etc/osbc/tls/carrier-msrp-ca.pem"},
		{Name: "recorders", CAFile: "/etc/osbc/tls/recorders-ca.pem", CertificateFile: "/etc/osbc/tls/recorder-client.crt", PrivateKeyFile: "/etc/osbc/tls/recorder-client.key"}}
	c.Trunks = []config.Trunk{
		{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp", LocalAddress: "192.0.2.20", MediaAddress: "192.0.2.20", MaxCalls: 50, EmergencyReserved: 5, Preemption: true, MaxReplayBody: 16000, MaxCPS: 20, CPSBurst: 40, Redirects: "block", Refer: "pass", PSAP: true, ReferTo: "peer", TransferCodes: []string{"*9XXXXX"}, Sources: []string{"203.0.113.7"},
			Distribution: "weighted", Weight: 3, Record: true, Alternates: []config.Alternate{{Host: "203.0.113.6", Port: 5060, Weight: 1}}},
		{Name: "psap-1", Host: "198.51.100.20", Port: 5061, Transport: "tls", TLSContext: "main", TLSServerName: "psap1.example.net", MediaSecurity: "required", AllowedCodecs: []string{"PCMU", "PCMA"}},
		{Name: "psap-2", Host: "198.51.100.21", Port: 5061, Transport: "tls", TLSContext: "main", TLSServerName: "psap1.example.net", MediaSecurity: "required", AllowedCodecs: []string{"PCMU", "PCMA"}},
	}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}, {Name: "psap", Prefix: "911", Trunk: "psap-1"}}
	c.Security = config.Security{AllowedSources: []string{"198.51.100.0/24"}, AllowClearSRTPKeys: true, Limits: config.Limits{MaxRefersPerCall: 20, UnknownInvitePerSec: 5, TrustedInvitePerSec: 50, GlobalInvitePerSec: 200, BanSeconds: 60, TCPPerSource: 20, SharedMemoryMB: 64}}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20", "2001:db8::20"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", MAC: "02:00:00:00:00:01"},
		{Name: "eno2", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1", "eno2"}, BondMode: "802.3ad", Role: "management", Addresses: []string{"10.0.0.5/24"}, Gateway: "10.0.0.1", MTU: 1500, AllowedSources: []string{"10.0.0.0/24"}, HTTPSPort: 9443, SSHPort: 2222},
		{Name: "eno3", Kind: "ethernet"},
		{Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service", Carries: []string{"signaling", "media"}, Addresses: []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"}, DefaultRoute: true, Gateway: "192.0.2.1", Gateway6: "fe80::1"},
		{Name: "eno4", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	c.HA = &config.HA{NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs: []string{"192.0.2.20/24", "2001:db8::20/64"}, ManagementVIP: "10.0.0.20/24", Gateway: "192.0.2.1", OnFenceFailure: "hold", HeartbeatMS: 500, DeadMS: 3000,
		Fence: &config.HAFence{Method: "ipmi", Address: "10.0.0.60", User: "fence", CredentialsFile: "/etc/osbc-ha/bmc-peer.cred", SystemGUID: "1111aaaa-bbbb-cccc-dddd-eeeeffff0000", CipherSuite: 3}} //nolint:gosec // a test value
	c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 10, TrustedFrom: "trunks_and_allowed"}
	c.Logging = &config.Logging{RetentionDays: 90}
	c.Monitoring = &config.Monitoring{GrafanaURL: "https://grafana.example.com:3000/grafana", DemoHistory: true}
	cdrOn := true
	c.CDR = &config.CDR{Enabled: &cdrOn, RetentionDays: 60, MaxTotalMB: 128, FileMB: 8, Fsync: "always"}
	c.SNMP = &config.SNMP{Port: 1161, AllowedSources: []string{"10.0.0.9", "10.0.0.128/25"}, SharedAddress: true, Contact: "NOC", Location: "Rack 4",
		Users: []config.SNMPUser{{Name: "nms", Auth: "sha512", AuthPasswordFile: "/etc/osbc-snmp-keys/nms-auth.secret", PrivPasswordFile: "/etc/osbc-snmp-keys/nms-priv.secret"}}} //nolint:gosec // paths, not passwords
	c.Classification = []config.ClassificationRule{{Name: "block-lab", Action: config.ClassReject, Sources: []string{"198.51.100.66"}},
		{Name: "esinet", Action: config.ClassAllow, Sources: []string{"198.51.100.0/24"}, Transport: "tls", LocalAddress: "192.0.2.20", TLSPeerName: "esrp.example.gov"}}
	c.Routing = []config.RoutingRule{{Name: "esinet-911", FromRules: []string{"esinet"}, Prefix: "911", To: []string{"psap-1"}},
		{Name: "from-carrier", FromTrunks: []string{"carrier-a"}, To: []string{"psap-1", "psap-2"}, FailoverOn: []int{503, 408}, Record: true},
		{Name: "n11", Pattern: "[2-9]11", To: []string{"psap-1"}},
		{Name: "ring-both", Prefix: "1555", To: []string{"psap-1", "psap-2"}, Mode: config.RoutingParallel}}
	c.NumberRules = []config.NumberRule{{Name: "us-in", Stage: "inbound", FromTrunks: []string{"carrier-a"}, FromRules: []string{"esinet"}, Pattern: "1xxxxxxxxxx", RemoveLeft: 1, RemoveRight: 0, AddPrefix: "0", AddSuffix: "9"},
		{Name: "psap-out", Stage: "outbound", ToTrunks: []string{"psap-1"}, Pattern: "xxxxxxxxxx", RemoveRight: 1, AddPrefix: "1"}}
	c.LoST = &config.LoST{Servers: []string{"https://ecrf.example.com/lost", "http://198.51.100.50:3100/lost"}, TLSContext: "main", InsecureHTTP: true,
		Service: "urn:service:sos", TimeoutMS: 500, DefaultTrunk: c.Trunks[0].Name, MaxCacheSeconds: 600, Workers: 8, DereferenceHosts: []string{"lis.example.com:443"}}
	c.Trunks[0].LoSTURIs = []string{"sip:psap@esrp.example.com"}
	c.MSRP = &config.MSRP{Port: 2900, MaxSessions: 500, MaxMessageBytes: 4096, ContentTypes: []string{"text/plain", "message/imdn+xml"}, TLSContext: "msrp-relay", TLSPort: 2901, Files: &config.MSRPFiles{ContentTypes: []string{"image/jpeg"}, MaxBytes: 1 << 20, BytesPerSecond: 1 << 20, TotalBytesPerSecond: 1 << 23}}
	c.Trunks[0].MSRP, c.Trunks[0].MSRPTLSContext = true, "carrier-msrp"
	c.SIPREC = &config.SIPREC{Servers: []string{"rec1.example.com:5060", "192.0.2.50:5060"}, Mode: "parallel", Parallel: 2, Transport: "tls", TLSContext: "recorders", TimeoutSeconds: 5}
	c.Trunks[0].EmergencyRequestURI = config.EmergencyURIRewrite
	c.Trunks[0].EmergencyByRules = true
	c.Trunks[0].MediaSource, c.Trunks[0].MediaNetworks = config.MediaSourceSignalled, []string{"203.0.113.64/26"}
	c.Security.MediaSource, c.Security.MediaNetworks = config.MediaSourceAny, []string{"198.51.100.0/24"}
	c.Trunks[0].MediaFromSIP, c.Security.MediaFromSIP = true, true
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", TLSContext: "main", InsecureHTTP: true, SingleServerOK: true, SpoolMaxMB: 4096, MaxAgeHours: 48,
		Servers: []config.I3LogServer{{URL: "https://log1.example.com/i3", Name: "primary"}, {URL: "http://198.51.100.61/i3"}},
		Signing: config.I3Signing{Mode: config.I3SignRequire, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3.pem"}}
	c.Capture = &config.Capture{Feeds: []config.CaptureFeed{
		{Name: "ops", Type: config.CaptureTypeHEP, Address: "capture.example.com:9060", TLSContext: "main", SIP: true, IncludeBodies: true, CaptureID: 2001, HEPVersion: 3, Interface: "eno3.100", AuthKeyFile: "/etc/osbc-capture/ops.secret", MaxPPS: 500},
		{Name: "stats", Type: config.CaptureTypeHEP, Address: "198.51.100.30", Transport: config.CaptureTCP, InsecurePlaintext: true, RTCP: true, CaptureID: 2002, Interface: "eno3.100", AllowLocal: true},
	}}
	c.TopologyHiding = &config.TopologyHiding{MaskAddress: c.Listen.Address}
	c.ProxySets = []config.ProxySet{{Name: "carrier-nodes", Elements: []config.ProxyElement{{Address: "203.0.113.128/28", Ports: []string{"5060", "16384-32767"}, Protocols: []string{"sip-udp", "rtp"}}, {Address: "sip.carrier.example.net"}}}}
	c.Trunks[0].ProxySets = []string{"carrier-nodes"}
	// a trunk that sends calls to its proxy sets (the others have a weighted distribution or a parallel rule, which it cannot have)
	c.ProxySets = append(c.ProxySets, config.ProxySet{Name: "gateway-nodes", Elements: []config.ProxyElement{{Address: "203.0.113.200", Ports: []string{"5060"}, Protocols: []string{"sip-udp"}}}})
	c.Trunks = append(c.Trunks, config.Trunk{Name: "gateway", Host: "203.0.113.199", Port: 5060, Transport: "udp", ProxySets: []string{"gateway-nodes"}, SendToProxySets: true})
	return c
}

// renderable is c without LoST routing, which the renderer refuses until it exists.
func renderable(c config.Config) config.Config {
	c.LoST, c.I3Logging = nil, nil
	c.Trunks = append([]config.Trunk(nil), c.Trunks...)
	for i := range c.Trunks {
		c.Trunks[i].LoSTURIs, c.Trunks[i].EmergencyRequestURI, c.Trunks[i].EmergencyByRules = nil, "", false
	}
	return c
}

func allFeatures() license.Entitlements {
	return license.Entitlements{Version: 1, Edition: "test", HostID: license.AnyHost, MaxSessions: 1000, Perpetual: true,
		Features: []license.Feature{license.FeatureCore, license.FeatureTLS, license.FeatureNENA, license.FeatureHA, license.FeatureSIPREC}}
}

func mustExport(t *testing.T, c config.Config, sections []string) []byte {
	t.Helper()
	raw, err := Export(c, sections, fixedNow)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	return raw
}

type exported struct {
	Format     string                     `json:"format"`
	Version    int                        `json:"version"`
	ExportedAt string                     `json:"exported_at"`
	Sections   []string                   `json:"sections"`
	HostBound  []string                   `json:"host_bound"`
	Config     map[string]json.RawMessage `json:"config"`
}

func decode(t *testing.T, raw []byte) exported {
	t.Helper()
	var e exported
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, raw)
	}
	return e
}

func TestExportWholeConfigurationHasTheEnvelope(t *testing.T) {
	e := decode(t, mustExport(t, sample(), nil))
	if e.Format != "osbc-config" || e.Version != 1 {
		t.Fatalf("format %q version %d", e.Format, e.Version)
	}
	if ts, err := time.Parse(time.RFC3339, e.ExportedAt); err != nil || !ts.Equal(fixedNow) || !strings.HasSuffix(e.ExportedAt, "Z") {
		t.Fatalf("exported_at %q is not the UTC time given", e.ExportedAt)
	}
	if !reflect.DeepEqual(e.Sections, Sections) || len(Sections) == 0 {
		t.Fatalf("sections %v, want all %v", e.Sections, Sections)
	}
	if !reflect.DeepEqual(e.HostBound, []string{"listen", "rtpengine", "interfaces", "ha"}) {
		t.Fatalf("host_bound %v", e.HostBound)
	}
	for _, k := range []string{"listen", "rtpengine", "trunks", "routes", "timers"} {
		if _, ok := e.Config[k]; !ok {
			t.Errorf("config lacks %q", k)
		}
	}
}

func TestExportChosenSectionsOnly(t *testing.T) {
	e := decode(t, mustExport(t, sample(), []string{"routes", "trunks"}))
	if !reflect.DeepEqual(e.Sections, []string{"trunks", "routes"}) { // always in the canonical order
		t.Fatalf("sections %v", e.Sections)
	}
	if len(e.Config) != 2 || e.Config["trunks"] == nil || e.Config["routes"] == nil {
		t.Fatalf("config has %v", e.Config)
	}
	if len(e.HostBound) != 0 {
		t.Fatalf("a document without host-bound sections lists %v", e.HostBound)
	}
}

func TestExportRefusesUnknownOrRepeatedSections(t *testing.T) {
	for _, s := range [][]string{{"nope"}, {"trunks", "trunks"}, {""}, {"Trunks"}} {
		if _, err := Export(sample(), s, fixedNow); err == nil {
			t.Errorf("Export(%q) was accepted", s)
		}
	}
}

func TestExportIsDeterministic(t *testing.T) {
	if a, b := mustExport(t, sample(), nil), mustExport(t, sample(), nil); !bytes.Equal(a, b) {
		t.Fatal("two exports of the same configuration differ")
	}
}

func TestExportThenImportRendersByteIdenticalFiles(t *testing.T) {
	c := full()
	if err := c.Validate(); err != nil {
		t.Fatalf("the full sample is not valid: %v", err)
	}
	want, err := render.KamailioWith(renderable(c), allFeatures(), render.Runtime{SessionPassword: strings.Repeat("ab", 32), CaptureKeys: map[string]string{"/etc/osbc-capture/ops.secret": "test-key"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(mustExport(t, c, nil), config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if !reflect.DeepEqual(res.Config, c) {
		t.Fatalf("the imported configuration differs:\n%+v\n%+v", res.Config, c)
	}
	got, err := render.KamailioWith(renderable(res.Config), allFeatures(), render.Runtime{SessionPassword: strings.Repeat("ab", 32), CaptureKeys: map[string]string{"/etc/osbc-capture/ops.secret": "test-key"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatal("the imported configuration renders differently")
	}
	if res.FromVersion != 1 {
		t.Fatalf("FromVersion %d", res.FromVersion)
	}
}

func TestImportDoesNotTakeHostBoundSectionsUnlessAsked(t *testing.T) {
	other := sample()
	other.Listen.Address = "192.0.2.99"
	other.RTPEngine.MediaAddresses = []string{"192.0.2.99"}
	doc := mustExport(t, sample(), nil)

	res, err := Import(doc, other, ImportOptions{})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Config.Listen.Address != "192.0.2.99" || res.Config.RTPEngine.MediaAddresses[0] != "192.0.2.99" {
		t.Fatalf("host-bound sections were taken: %+v %+v", res.Config.Listen, res.Config.RTPEngine)
	}
	if !reflect.DeepEqual(res.Skipped, []string{"listen", "rtpengine", "interfaces", "ha"}) {
		t.Fatalf("Skipped %v", res.Skipped)
	}
	if res.Config.Timers.RingSeconds != 120 {
		t.Fatal("the other sections were not taken")
	}

	res, err = Import(doc, other, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.Listen.Address != "192.0.2.10" || len(res.Skipped) != 0 {
		t.Fatalf("with host-bound: %v %+v skipped %v", err, res.Config.Listen, res.Skipped)
	}
}

func TestImportOnAnEmptyHostWithoutHostBoundSaysSo(t *testing.T) {
	_, err := Import(mustExport(t, sample(), nil), config.Config{}, ImportOptions{})
	if err == nil || !strings.Contains(err.Error(), "host-bound") {
		t.Fatalf("got %v, want a refusal that names the host-bound sections", err)
	}
}

func TestPartialImportKeepsTheOtherSections(t *testing.T) {
	base := sample()
	src := sample()
	src.Timers = config.Timers{RingSeconds: 60, MaxCallSeconds: 3600}
	src.Trunks[0].Host = "203.0.113.77"
	res, err := Import(mustExport(t, src, []string{"timers"}), base, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Config.Timers.RingSeconds != 60 || res.Config.Trunks[0].Host != "203.0.113.5" {
		t.Fatalf("got %+v", res.Config)
	}
	if !reflect.DeepEqual(res.Applied, []string{"timers"}) {
		t.Fatalf("Applied %v", res.Applied)
	}
}

func TestImportNeverChangesTheBase(t *testing.T) {
	base := sample()
	src := sample()
	src.Trunks = append(src.Trunks, config.Trunk{Name: "carrier-b", Host: "203.0.113.6", Port: 5060, Transport: "udp"})
	src.Routes = append(src.Routes, config.Route{Name: "ca", Prefix: "1604", Trunk: "carrier-b"})
	if _, err := Import(mustExport(t, src, nil), base, ImportOptions{IncludeHostBound: true}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base, sample()) {
		t.Fatal("Import changed the base configuration")
	}
}

func TestImportRefusesAnInvalidConfigurationAndChangesNothing(t *testing.T) {
	src := sample()
	src.Routes[0].Trunk = "no-such-trunk"
	base := sample()
	if _, err := Import(mustExport(t, src, nil), base, ImportOptions{IncludeHostBound: true}); err == nil {
		t.Fatal("a configuration that fails validation was imported")
	}
	if !reflect.DeepEqual(base, sample()) {
		t.Fatal("base changed")
	}
}

func TestImportRefusesPathLikeValues(t *testing.T) {
	doc := mustExport(t, sample(), nil)
	for _, bad := range []string{"../../etc/shadow", "/etc/passwd", "a\x00b", "a/../b"} {
		hostile := bytes.ReplaceAll(doc, []byte(`"carrier-a"`), []byte(`"`+jsonEscape(bad)+`"`))
		if _, err := Import(hostile, config.Config{}, ImportOptions{IncludeHostBound: true}); err == nil {
			t.Errorf("trunk name %q was imported", bad)
		}
	}
}

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func TestImportRefusesWhatIsNotOurDocument(t *testing.T) {
	good := string(mustExport(t, sample(), nil))
	mut := func(from, to string) string {
		if !strings.Contains(good, from) {
			t.Fatalf("test bug: %q not in the document", from)
		}
		return strings.Replace(good, from, to, 1)
	}
	cases := map[string]string{
		"wrong format":         mut(`"osbc-config"`, `"other"`),
		"no format":            mut(`"format": "osbc-config",`, ``),
		"newer version":        mut(`"version": 1`, `"version": 2`),
		"version zero":         mut(`"version": 1`, `"version": 0`),
		"negative version":     mut(`"version": 1`, `"version": -1`),
		"string version":       mut(`"version": 1`, `"version": "1"`),
		"fractional version":   mut(`"version": 1`, `"version": 1.5`),
		"huge version":         mut(`"version": 1`, `"version": 99999999999999999999`),
		"no version":           mut(`"version": 1,`, ``),
		"unknown exported key": mut(`"format"`, `"extra": 1, "format"`),
		"duplicate exported":   mut(`"format": "osbc-config"`, `"format": "osbc-config", "format": "osbc-config"`),
		"folded duplicate":     mut(`"format": "osbc-config"`, `"format": "osbc-config", "FORMAT": "osbc-config"`),
		"unknown config key":   mut(`"timers": {`, `"surprise": 1, "timers": {`),
		"duplicate config key": mut(`"timers": {`, `"timers": {}, "timers": {`),
		"sections not a list":  mut(`"sections": [`, `"sections": "x", "z": [`),
		"unknown section":      mut(`"sections": [`, `"sections": ["bogus", `),
		"repeated section":     mut(`"sections": [`, `"sections": ["trunks", `),
		"null":                 `null`,
		"array":                `[]`,
		"string":               `"x"`,
		"empty":                ``,
		"two documents":        good + good,
		"trailing garbage":     good + `x`,
		"config is a list":     mut(`"config": {`, `"config": [{`),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Import([]byte(doc), config.Config{}, ImportOptions{IncludeHostBound: true}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestImportRefusesAConfigKeyOutsideTheListedSections(t *testing.T) {
	doc := string(mustExport(t, sample(), []string{"timers"}))
	doc = strings.Replace(doc, `"timers": {`, `"routes": [], "timers": {`, 1)
	if _, err := Import([]byte(doc), sample(), ImportOptions{}); err == nil {
		t.Fatal("a config key that the sections list does not name was accepted")
	}
}

func TestNewerVersionMessageSaysWhatToDo(t *testing.T) {
	doc := strings.Replace(string(mustExport(t, sample(), nil)), `"version": 1`, `"version": 7`, 1)
	_, err := Import([]byte(doc), config.Config{}, ImportOptions{IncludeHostBound: true})
	if err == nil || !strings.Contains(err.Error(), "newer") || !strings.Contains(err.Error(), "7") {
		t.Fatalf("got %v", err)
	}
}

func TestImportRefusesAHugeDocumentBySize(t *testing.T) {
	good := mustExport(t, sample(), nil)
	pad := bytes.Repeat([]byte(" "), MaxBytes) // white space: the document is otherwise valid
	_, err := Import(append(append([]byte{}, good...), pad...), sample(), ImportOptions{IncludeHostBound: true})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v", err)
	}
	if _, err := Import(append(append([]byte{}, good...), pad[:MaxBytes-len(good)]...), sample(), ImportOptions{IncludeHostBound: true}); err != nil {
		t.Fatalf("a valid document of exactly the largest size was refused: %v", err)
	}
}

func TestImportRefusesDeepNestingBySayingSo(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200)
	doc := `{"format":"osbc-config","version":1,"sections":["timers"],"config":{"timers":` + deep + `}}`
	if _, err := Import([]byte(doc), sample(), ImportOptions{}); err == nil || !strings.Contains(err.Error(), "deeply") {
		t.Fatalf("got %v", err)
	}
}

func TestMigrationsRunInOrderFromTheDocumentsVersion(t *testing.T) {
	oldCurrent, oldMig := current, migrations
	t.Cleanup(func() { current, migrations = oldCurrent, oldMig })
	current = 3
	var order []int
	migrations = map[int]migration{
		1: func(d *doc) error { // 1 -> 2: the section "ring" became "timers"
			order = append(order, 1)
			if v, ok := d.Config["ring"]; ok {
				d.Config["timers"] = v
				delete(d.Config, "ring")
				for i, s := range d.Sections {
					if s == "ring" {
						d.Sections[i] = "timers"
					}
				}
			}
			return nil
		},
		2: func(d *doc) error { order = append(order, 2); return nil },
	}
	old := `{"format":"osbc-config","version":1,"sections":["ring"],"config":{"ring":{"ring_seconds":45,"max_call_seconds":3600}}}`
	res, err := Import([]byte(old), sample(), ImportOptions{})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if !reflect.DeepEqual(order, []int{1, 2}) || res.FromVersion != 1 || res.Config.Timers.RingSeconds != 45 {
		t.Fatalf("order %v from %d config %+v", order, res.FromVersion, res.Config.Timers)
	}
	if _, err := Import([]byte(strings.Replace(old, `"version":1`, `"version":2`, 1)), sample(), ImportOptions{}); err == nil {
		t.Fatal("a version-2 document with the old section name was accepted") // only the 2 -> 3 migration runs: "ring" is unknown
	}
}

func TestAMissingMigrationIsRefusedNotSkipped(t *testing.T) {
	oldCurrent, oldMig := current, migrations
	t.Cleanup(func() { current, migrations = oldCurrent, oldMig })
	current = 2
	migrations = map[int]migration{}
	doc := `{"format":"osbc-config","version":1,"sections":[],"config":{}}`
	if _, err := Import([]byte(doc), sample(), ImportOptions{}); err == nil {
		t.Fatal("a document with no migration path was accepted")
	}
}

func TestGoldenDocumentsOfEveryReleasedVersionStillImport(t *testing.T) {
	files, _ := filepath.Glob("testdata/v*.json")
	if len(files) == 0 {
		t.Fatal("no golden documents")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // test path
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true}); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestVersion1FormatIsPinned(t *testing.T) {
	want, err := os.ReadFile("testdata/v1_full.json")
	if err != nil {
		t.Fatal(err)
	}
	got := mustExport(t, full(), nil)
	if *update {
		if err := os.WriteFile("testdata/v1_full.json", got, 0o600); err != nil {
			t.Fatal(err)
		}
		want = got
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the version 1 export changed; that needs a new document version and a migration, not an edit of the golden file:\n%s", got)
	}
	res, err := Import(want, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || !reflect.DeepEqual(res.Config, full()) {
		t.Fatalf("golden import: %v", err)
	}
}

// reviewedFileFields are the fields whose names look like they could hold a secret and that hold a file name instead: each is checked against
// the one shape a certificate, key or CA file reference may take (internal/config/tls.go) and never holds key material.
var reviewedFileFields = map[string]bool{
	"Config.TLSContexts.CertificateFile": true,
	"Config.TLSContexts.PrivateKeyFile":  true,
	// a switch (true or false), never key material
	"Config.Security.AllowClearSRTPKeys": true,
	// public addresses of revocation lists: the validator refuses credentials, a query and a fragment, so nothing secret fits
	"Config.TLSContexts.CRLURLs": true,
	// the IPMI cipher suite number (3 or 17) of the fence, never key material
	"Config.HA.Fence.CipherSuite": true,
	// the OCSP responder's public address (the validator refuses credentials, a query and a fragment) and the file names of the peers' public certificates (the validator refuses a .key)
	"Config.TLSContexts.OCSPURL":       true,
	"Config.TLSContexts.OCSPCertFiles": true,
	// the place of the file that unlocks the peer's BMC: a path directly in /etc/osbc-ha, never the secret (there is no field for one)
	"Config.HA.Fence.CredentialsFile": true,
	// Grafana's public address: the validator refuses credentials, a query, a fragment and every escape, so nothing secret fits
	"Config.Monitoring.GrafanaURL": true,
	// the Logging Services' addresses: the validator refuses credentials, a query and a fragment, so nothing secret fits
	"Config.I3Logging.Servers.URL": true,
	// the signing section holds the paths of the key and the certificate (the one shape of a TLS file reference, .key only for the key), never key material
	"Config.I3Logging.Signing":      true,
	"Config.I3Logging.Signing.Key":  true,
	"Config.I3Logging.Signing.Cert": true,
	// the place of the file that holds the receiver's password: a .secret file directly in /etc/osbc-capture, never the password (there is no field for one)
	"Config.Capture.Feeds.AuthKeyFile": true,
	// the section of the SNMPv3 agent, its authentication protocol (a word) and the places of the password files: .secret files directly in /etc/osbc-snmp-keys, never the passwords
	"Config.SNMP":                        true,
	"Config.SNMP.Users.Auth":             true,
	"Config.SNMP.Users.AuthPasswordFile": true,
	"Config.SNMP.Users.PrivPasswordFile": true,
}

// A plain export never carries a secret. The configuration holds paths to key files and no key material, and this fails when a field that
// could hold one is added to the configuration without a decision about the export.
func TestNoConfigurationFieldCanHoldASecret(t *testing.T) {
	secretish := regexp.MustCompile(`(?i)pass|secret|token|credential|psk|private|key|auth|pin|ha1|digest|hash|bearer|cookie|community|licen|api|cert|pem|salt|seed|sign|cipher|vault|ldap|oidc|radius|snmp|webhook|url`)
	used := map[string]bool{}
	var walk func(t reflect.Type, path string)
	seen := map[reflect.Type]bool{}
	walk = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Map {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || seen[rt] {
			return
		}
		seen[rt] = true
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "-" {
				t.Errorf("%s.%s is hidden from JSON: a field the export cannot see is a field the import cannot restore", path, f.Name)
			}
			full := path + "." + f.Name
			if secretish.MatchString(name) {
				if !reviewedFileFields[full] {
					t.Errorf("%s (%q) may hold a secret: decide how the export treats it (docs/CONFIG.md), then add it to reviewedFileFields", full, name)
				}
				used[full] = true
			}
			walk(f.Type, full)
		}
	}
	walk(reflect.TypeOf(config.Config{}), "Config")
	for f := range reviewedFileFields {
		if !used[f] {
			t.Errorf("%s is in reviewedFileFields but no such field looks secret-like any more: remove it", f)
		}
	}
}

func TestExportOfAFullConfigurationHoldsNoKeyMaterial(t *testing.T) {
	raw := string(mustExport(t, sample(), nil))
	for _, s := range []string{"BEGIN ", "PRIVATE KEY", "password", "secret"} {
		if strings.Contains(raw, s) {
			t.Errorf("the export contains %q", s)
		}
	}
}

func TestSectionsCoverEveryConfigField(t *testing.T) {
	var names []string
	rt := reflect.TypeOf(config.Config{})
	for i := 0; i < rt.NumField(); i++ {
		names = append(names, strings.Split(rt.Field(i).Tag.Get("json"), ",")[0])
	}
	if !reflect.DeepEqual(names, Sections) {
		t.Fatalf("Sections %v must name every top-level field of config.Config in order %v: a field outside it would be lost by an export", Sections, names)
	}
}

func TestExportNamesEverySectionItListsEvenWhenEmpty(t *testing.T) {
	e := decode(t, mustExport(t, sample(), nil))
	for _, k := range Sections {
		if _, ok := e.Config[k]; !ok {
			t.Errorf("section %q is listed but has no entry in config: an import could not tell empty from lost", k)
		}
	}
	if string(e.Config["emergency"]) != "null" || string(e.Config["tls_contexts"]) != "[]" || string(e.Config["lost"]) != "null" {
		t.Errorf("emergency %s, tls_contexts %s", e.Config["emergency"], e.Config["tls_contexts"])
	}
}

func TestImportRefusesANamedSectionThatIsMissingFromConfig(t *testing.T) {
	for name, doc := range map[string]string{
		"all missing":    `{"format":"osbc-config","version":1,"sections":["trunks","routes","emergency"],"config":{}}`,
		"one missing":    `{"format":"osbc-config","version":1,"sections":["trunks","routes"],"config":{"trunks":[]}}`,
		"null object":    `{"format":"osbc-config","version":1,"sections":["timers"],"config":{"timers":null}}`,
		"null listen":    `{"format":"osbc-config","version":1,"sections":["listen"],"config":{"listen":null}}`,
		"null security":  `{"format":"osbc-config","version":1,"sections":["security"],"config":{"security":null}}`,
		"null rtpengine": `{"format":"osbc-config","version":1,"sections":["rtpengine"],"config":{"rtpengine":null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Import([]byte(doc), full(), ImportOptions{IncludeHostBound: true})
			if err == nil || (!strings.Contains(err.Error(), "missing") && !strings.Contains(err.Error(), "null")) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestImportReportsTheSectionsItEmpties(t *testing.T) {
	src := full()
	src = renderable(src) // LoST routing needs the emergency class
	src.Emergency = nil
	src.MSRP, src.Trunks[0].MSRP, src.Trunks[0].MSRPTLSContext = nil, false, "" // so does the MSRP relay
	src.TLSContexts = nil
	src.Listen.TLSPort, src.Listen.TLSContext = 0, ""
	src.Trunks = src.Trunks[:1]
	src.Routes = src.Routes[:1]
	res, err := Import(mustExport(t, src, []string{"emergency", "tls_contexts", "timers"}), full(), ImportOptions{})
	if err == nil {
		t.Fatalf("dropping the TLS contexts while the listener and a trunk use them must not validate: %+v", res.Config.TLSContexts)
	}
	base := renderable(full())
	base.MSRP, base.Trunks[0].MSRP, base.Trunks[0].MSRPTLSContext = nil, false, ""
	base.Trunks[0].EmergencyReserved, base.Trunks[0].Preemption = 0, false // a trunk that reserves capacity for emergency calls needs the class (so does one that preempts)
	res, err = Import(mustExport(t, src, []string{"emergency"}), base, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Cleared, []string{"emergency"}) || res.Config.Emergency != nil {
		t.Fatalf("Cleared %v emergency %v", res.Cleared, res.Config.Emergency)
	}
	res, err = Import(mustExport(t, sample(), []string{"emergency"}), sample(), ImportOptions{})
	if err != nil || len(res.Cleared) != 0 {
		t.Fatalf("a section that was empty and stays empty is not cleared: %v %v", err, res.Cleared)
	}
}

func TestASkippedSectionIsStillTypeChecked(t *testing.T) {
	good := string(mustExport(t, sample(), nil))
	doc := strings.Replace(good, `"listen": {`, `"listen": 42, "x": {`, 1)
	if _, err := Import([]byte(doc), sample(), ImportOptions{}); err == nil {
		t.Fatal("a wrong type in a host-bound section that is left alone was accepted")
	}
	doc = strings.Replace(good, `"tcp_port": 5060`, `"tcp_port": "5060"`, 1)
	if _, err := Import([]byte(doc), sample(), ImportOptions{}); err == nil {
		t.Fatal("a string for a port in a skipped section was accepted")
	}
}

func TestHostBoundInTheDocumentMustBeWhatTheSectionsImply(t *testing.T) {
	good := string(mustExport(t, sample(), nil))
	for name, repl := range map[string]string{
		"duplicate": `"host_bound": ["listen", "listen"]`,
		"unknown":   `"host_bound": ["listen", "rtpengine", "bogus"]`,
		"not bound": `"host_bound": ["trunks"]`,
		"missing":   `"host_bound": ["listen"]`,
		"empty":     `"host_bound": []`,
	} {
		doc := regexp.MustCompile(`"host_bound": \[[^\]]*\]`).ReplaceAllString(good, repl)
		if doc == good {
			t.Fatal("test bug")
		}
		if _, err := Import([]byte(doc), sample(), ImportOptions{IncludeHostBound: true}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a document that does not carry the field is fine
	doc := regexp.MustCompile(`(?s)"host_bound": \[[^\]]*\],\s*`).ReplaceAllString(good, "")
	if _, err := Import([]byte(doc), sample(), ImportOptions{IncludeHostBound: true}); err != nil {
		t.Errorf("without host_bound: %v", err)
	}
}

func TestTheFullSampleSetsEveryField(t *testing.T) {
	seen, set := map[string]bool{}, map[string]bool{}
	var walk func(v reflect.Value, path string)
	walk = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Pointer:
			seen[path] = true
			if !v.IsNil() {
				set[path] = true
				walk(v.Elem(), path)
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if !v.Type().Field(i).IsExported() {
					continue // worked out at run time (config.Interface.virtual), never part of a document
				}
				walk(v.Field(i), path+"."+v.Type().Field(i).Name)
			}
		case reflect.Slice:
			seen[path] = true
			for i := 0; i < v.Len(); i++ { // the elements share the path: a field counts when one element sets it
				set[path] = true
				walk(v.Index(i), path)
			}
		default:
			seen[path] = true
			if !v.IsZero() {
				set[path] = true
			}
		}
	}
	walk(reflect.ValueOf(full()), "Config")
	// the fence has three methods, and a configuration has one: full() is the ipmi one, the fields of redfish and proxmox are covered by TestARedfishFenceRoundTrips and TestAProxmoxFenceRoundTrips
	for _, f := range []string{"SystemID", "SystemUUID", "Port", "CAFile", "Node", "VMID"} {
		delete(seen, "Config.HA.Fence."+f)
	}
	for p := range seen {
		if !set[p] {
			t.Errorf("%s is not set in full(): set it, so that the golden document carries its name", p)
		}
	}
}

func TestDecodeAndMergeAreImportInTwoSteps(t *testing.T) {
	doc := mustExport(t, full(), nil)
	p, err := Decode(doc)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	base := sample()
	got, err := p.Merge(base, ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	want, err := Import(doc, base, ImportOptions{IncludeHostBound: true})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Import: %v\n%+v\n%+v", err, got, want)
	}
	// one decoded document can be merged on any number of bases
	if _, err := p.Merge(config.Config{}, ImportOptions{IncludeHostBound: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode([]byte(`{"format":"x"}`)); err == nil {
		t.Fatal("a document that is not ours was decoded")
	}
}

// An old document brings its own listen and media addresses with the host-bound sections: put into a host that has links, they must be on those links,
// and a document whose addresses are not is refused whole, naming the problem, with nothing taken.
func TestAHostBoundImportMustFitTheHostsLinks(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_interfaces.json")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Import(raw, full(), ImportOptions{IncludeHostBound: true})
	if err == nil || !strings.Contains(err.Error(), "media address") {
		t.Errorf("%v", err)
	}
}

// A document made before the interfaces section existed has no entry for it: it still imports, with or without the host-bound sections, and leaves
// the interfaces of the configuration it is imported into as they are.
func TestADocumentMadeBeforeInterfacesStillImportsAndLeavesThemAlone(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_interfaces.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, withHost := range []bool{false, true} {
		base := full()
		// the document is older than several listen addresses: its trunks are host names, which a configuration with listeners of both families refuses
		base.Listen.Addresses = nil
		// and older than the classification rules: those of `full` name its listen addresses
		base.Classification = nil
		base.Routing = nil // newer still, and they name those rules
		base.NumberRules = nil
		base.TopologyHiding = nil // and the topology section, which names a listen address
		// and older than the pair: its trunks name the node's own addresses, which a pair does not have in its shared configuration
		base.HA, base.SNMP = nil, nil
		base.MSRP, base.Trunks[0].MSRP, base.Trunks[0].MSRPTLSContext = nil, false, "" // the old document has no trunk with msrp, and keeps the section otherwise
		base.SIPREC.Transport, base.SIPREC.TLSContext = "", ""                         // and older than the tls transport of the recording client, whose context the old document lacks
		base.Listen.Address = "192.0.2.10"
		base.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
		if withHost {
			// the document's own listen and media addresses replace the configuration's: they would not be on the links of `full`, which is refused
			// (the addresses of the services must be on the links that carry them), so the host has no links here
			base.Interfaces = nil
			for i := range base.Capture.Feeds { // a feed names a link of the interfaces
				base.Capture.Feeds[i].Interface = ""
			}
			base.HA = nil // a pair is named by the links it runs on
		}
		res, err := Import(raw, base, ImportOptions{IncludeHostBound: withHost})
		if err != nil {
			t.Fatalf("host-bound %v: %v", withHost, err)
		}
		if !reflect.DeepEqual(res.Config.Interfaces, base.Interfaces) {
			t.Errorf("host-bound %v: the interfaces changed: %+v", withHost, res.Config.Interfaces)
		}
		for _, s := range res.Skipped {
			if s == "interfaces" {
				t.Errorf("host-bound %v: the interfaces were skipped as a section the document names", withHost)
			}
		}
	}
}

func TestTheLoggingSectionTravelsAndIsEmptyWhenAbsent(t *testing.T) {
	src := sample()
	src.Logging = &config.Logging{RetentionDays: 90}
	res, err := Import(mustExport(t, src, []string{"logging"}), sample(), ImportOptions{})
	if err != nil || res.Config.Logging == nil || res.Config.Logging.RetentionDays != 90 {
		t.Fatalf("%v %+v", err, res.Config.Logging)
	}
	e := decode(t, mustExport(t, sample(), []string{"logging"}))
	if string(e.Config["logging"]) != "null" {
		t.Errorf("absent logging section exported as %s", e.Config["logging"])
	}
	res, err = Import(mustExport(t, sample(), []string{"logging"}), src, ImportOptions{})
	if err != nil || res.Config.Logging != nil {
		t.Fatalf("an import of an absent section must empty it: %v %+v", err, res.Config.Logging)
	}
}

func TestTheLoSTSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"lost"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.LoST, src.LoST) {
		t.Fatalf("%v %+v", err, res.Config.LoST)
	}
	// emptying the section while the trunks still carry their LoST URIs is not valid
	if _, err := Import(mustExport(t, sample(), []string{"lost"}), full(), ImportOptions{}); err == nil {
		t.Fatal("trunks with lost_uris and no lost section were accepted")
	}
	res, err = Import(mustExport(t, renderable(src), []string{"lost", "trunks"}), full(), ImportOptions{})
	if err != nil || res.Config.LoST != nil || !reflect.DeepEqual(res.Cleared, []string{"lost"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.LoST)
	}
}

func TestTheI3LoggingSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"i3_logging"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.I3Logging, src.I3Logging) {
		t.Fatalf("%v %+v", err, res.Config.I3Logging)
	}
	e := mustExport(t, renderable(full()), nil)
	if !strings.Contains(string(e), `"i3_logging": null`) && !strings.Contains(string(e), `"i3_logging":null`) {
		t.Errorf("an absent section is not named in the export")
	}
	res, err = Import(mustExport(t, renderable(src), []string{"i3_logging"}), full(), ImportOptions{})
	if err != nil || res.Config.I3Logging != nil || !reflect.DeepEqual(res.Cleared, []string{"i3_logging"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.I3Logging)
	}
}

// The golden document of the format before the section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeI3LoggingStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_i3log.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.I3Logging != nil {
		t.Fatalf("%v %+v", err, res.Config.I3Logging)
	}
}

// The golden document of the format before the capture section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeCaptureStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_capture.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.Capture != nil {
		t.Fatalf("%v %+v", err, res.Config.Capture)
	}
}

// The golden document of the format before the topology_hiding section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeTopologyHidingStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_topology.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.TopologyHiding != nil {
		t.Fatalf("%v %+v", err, res.Config.TopologyHiding)
	}
}

// The golden document of the format before the lost section had dereference_hosts still imports, and leaves them empty.
func TestAnExportMadeBeforeLocationByReferenceStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_lostderef.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.LoST == nil || len(res.Config.LoST.DereferenceHosts) != 0 {
		t.Fatalf("%v %+v", err, res.Config.LoST)
	}
}

// The golden document of the format before trunks had allowed_codecs still imports, and leaves them empty.
func TestAnExportMadeBeforeAllowedCodecsStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_codecs.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range res.Config.Trunks {
		if len(tr.AllowedCodecs) != 0 {
			t.Fatalf("trunk %s: %v", tr.Name, tr.AllowedCodecs)
		}
	}
}

func TestTheTopologyHidingSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"topology_hiding"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.TopologyHiding, src.TopologyHiding) {
		t.Fatalf("%v %+v", err, res.Config.TopologyHiding)
	}
	src.TopologyHiding = nil
	res, err = Import(mustExport(t, src, []string{"topology_hiding"}), full(), ImportOptions{})
	if err != nil || res.Config.TopologyHiding != nil || !reflect.DeepEqual(res.Cleared, []string{"topology_hiding"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.TopologyHiding)
	}
}

func TestTheCaptureSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"capture"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.Capture, src.Capture) {
		t.Fatalf("%v %+v", err, res.Config.Capture)
	}
	src.Capture = nil
	res, err = Import(mustExport(t, src, []string{"capture"}), full(), ImportOptions{})
	if err != nil || res.Config.Capture != nil || !reflect.DeepEqual(res.Cleared, []string{"capture"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.Capture)
	}
}

// The golden document of the format before the classification section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeClassificationStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_classification.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.Classification != nil {
		t.Fatalf("%v %+v", err, res.Config.Classification)
	}
}

func TestTheClassificationSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"classification"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.Classification, src.Classification) {
		t.Fatalf("%v %+v", err, res.Config.Classification)
	}
	src.Classification = nil
	current := full()
	current.Routing = nil // its rules name classification rules, which must not go from under them
	current.NumberRules = nil
	res, err = Import(mustExport(t, src, []string{"classification"}), current, ImportOptions{})
	if err != nil || len(res.Config.Classification) != 0 || !reflect.DeepEqual(res.Cleared, []string{"classification"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.Classification)
	}
}

// The golden document of the format before the routing section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeRoutingStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_routing.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.Routing != nil {
		t.Fatalf("%v %+v", err, res.Config.Routing)
	}
}

func TestTheRoutingSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"routing"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.Routing, src.Routing) {
		t.Fatalf("%v %+v", err, res.Config.Routing)
	}
	src.Routing = nil
	res, err = Import(mustExport(t, src, []string{"routing"}), full(), ImportOptions{})
	if err != nil || len(res.Config.Routing) != 0 || !reflect.DeepEqual(res.Cleared, []string{"routing"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.Routing)
	}
}

// The golden document of the format before the msrp section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeMSRPStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_msrp.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.MSRP != nil {
		t.Fatalf("%v %+v", err, res.Config.MSRP)
	}
}

func TestTheMSRPSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"msrp"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.MSRP, src.MSRP) {
		t.Fatalf("%v %+v", err, res.Config.MSRP)
	}
	src.MSRP = nil
	without := full()
	without.Trunks[0].MSRP, without.Trunks[0].MSRPTLSContext = false, "" // a trunk with msrp needs the section
	res, err = Import(mustExport(t, src, []string{"msrp"}), without, ImportOptions{})
	if err != nil || res.Config.MSRP != nil {
		t.Fatalf("%v %+v", err, res.Config.MSRP)
	}
}

// The golden document of the format before the siprec section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeSIPRECStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_siprec.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.SIPREC != nil {
		t.Fatalf("%v %+v", err, res.Config.SIPREC)
	}
}

func TestTheSIPRECSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"siprec"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.SIPREC, src.SIPREC) {
		t.Fatalf("%v %+v", err, res.Config.SIPREC)
	}
	// without the section nothing may record (a rule or a trunk that records needs it)
	src.SIPREC = nil
	base := full()
	for i := range base.Trunks {
		base.Trunks[i].Record = false
	}
	for i := range base.Routing {
		base.Routing[i].Record = false
	}
	res, err = Import(mustExport(t, src, []string{"siprec"}), base, ImportOptions{})
	if err != nil || res.Config.SIPREC != nil {
		t.Fatalf("%v %+v", err, res.Config.SIPREC)
	}
}

// The golden document of the format before MSRPS existed still imports: its msrp section has no TLS context and its trunk none either.
func TestAnExportMadeBeforeMSRPSStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_msrps.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.MSRP == nil || res.Config.MSRP.TLSContext != "" || res.Config.MSRP.TLSPort != 0 || res.Config.Trunks[0].MSRPTLSContext != "" {
		t.Fatalf("%v %+v", err, res.Config.MSRP)
	}
}

// The golden document of the format before files crossed still imports: its msrp section has none, so none cross.
func TestAnExportMadeBeforeMSRPFilesStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_msrp_files.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.MSRP == nil || res.Config.MSRP.Files != nil || res.Config.MSRP.TLSContext == "" {
		t.Fatalf("%v %+v", err, res.Config.MSRP)
	}
}

func TestARedfishFenceRoundTrips(t *testing.T) {
	c := full()
	c.HA.Fence = &config.HAFence{Method: "redfish", Address: c.HA.Fence.Address, Port: 8443, User: "fence", CredentialsFile: "/etc/osbc-ha/rf.cred", SystemID: "vm1", SystemUUID: "4c4c4544-0042-5710-8052-b4c04f4d3332", CAFile: "/etc/osbc-ha/ca.pem"} //nolint:gosec // a test value
	doc := mustExport(t, c, nil)
	res, err := Import(doc, full(), ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Config.HA.Fence, c.HA.Fence) {
		t.Errorf("%+v", res.Config.HA.Fence)
	}
}

// The golden document of the format before the management address of a pair existed still imports, and leaves it empty.
func TestAnExportMadeBeforeTheManagementVIPStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_mgmtvip.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.HA == nil || res.Config.HA.ManagementVIP != "" {
		t.Fatalf("%v %+v", err, res.Config.HA)
	}
}

func TestAProxmoxFenceRoundTrips(t *testing.T) {
	c := full()
	c.HA.Fence = &config.HAFence{Method: "proxmox", Address: c.HA.Fence.Address, Port: 8006, Node: "pve1", VMID: 101, User: "fence@pve!osbc", CredentialsFile: "/etc/osbc-ha/pve.cred", SystemUUID: "4c4c4544-0042-5710-8052-b4c04f4d3332", CAFile: "/etc/osbc-ha/ca.pem"} //nolint:gosec // a test value
	doc := mustExport(t, c, nil)
	res, err := Import(doc, full(), ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Config.HA.Fence, c.HA.Fence) {
		t.Errorf("%+v", res.Config.HA.Fence)
	}
}

// The golden document of the format before the IPMI cipher suite of the fence existed still imports, and leaves it at the default.
func TestAnExportMadeBeforeTheCipherSuiteStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_cipher.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.HA == nil || res.Config.HA.Fence == nil || res.Config.HA.Fence.CipherSuite != 0 {
		t.Fatalf("%v %+v", err, res.Config.HA)
	}
}

// The golden document of the format before the monitoring section existed still imports, and leaves the section empty.
func TestAnExportMadeBeforeMonitoringStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_monitoring.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.Monitoring != nil {
		t.Fatalf("%v %+v", err, res.Config.Monitoring)
	}
}

func TestTheMonitoringSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"monitoring"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.Monitoring, src.Monitoring) {
		t.Fatalf("%v %+v", err, res.Config.Monitoring)
	}
	src.Monitoring = nil
	res, err = Import(mustExport(t, src, []string{"monitoring"}), full(), ImportOptions{})
	if err != nil || res.Config.Monitoring != nil || !reflect.DeepEqual(res.Cleared, []string{"monitoring"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.Monitoring)
	}
}

func TestAnExportMadeBeforeMediaSourceStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_mediasource.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.UsesMediaSource() || res.Config.Trunks[0].MediaNetworks != nil || res.Config.Security.MediaNetworks != nil {
		t.Fatalf("%v %+v", err, res.Config.Security)
	}
}

func TestAnExportMadeBeforeSNMPStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_snmp.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.SNMP != nil {
		t.Fatalf("%v %+v", err, res.Config.SNMP)
	}
}

func TestTheSNMPSectionTravelsAndIsEmptiedWhenAbsent(t *testing.T) {
	src := full()
	res, err := Import(mustExport(t, src, []string{"snmp"}), full(), ImportOptions{})
	if err != nil || !reflect.DeepEqual(res.Config.SNMP, src.SNMP) {
		t.Fatalf("%v %+v", err, res.Config.SNMP)
	}
	src.SNMP = nil
	res, err = Import(mustExport(t, src, []string{"snmp"}), full(), ImportOptions{})
	if err != nil || res.Config.SNMP != nil || !reflect.DeepEqual(res.Cleared, []string{"snmp"}) {
		t.Fatalf("%v %v %+v", err, res.Cleared, res.Config.SNMP)
	}
}

func TestAnExportMadeBeforeProxySetsStillImports(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_full_before_proxysets.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(raw, config.Config{}, ImportOptions{IncludeHostBound: true})
	if err != nil || res.Config.ProxySets != nil || res.Config.Trunks[0].ProxySets != nil {
		t.Fatalf("%v %+v", err, res.Config.ProxySets)
	}
}
