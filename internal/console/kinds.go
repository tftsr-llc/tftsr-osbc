// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// The limits of a scan (docs/CONSOLE.md, "Network tools").
const (
	MaxScanHosts    = 256
	MaxScanPorts    = 1024
	MaxScanProbes   = 4096
	MaxUDPScanPorts = 32
	MaxUDPProbes    = 256
)

// kind is what a word may be: its check gives the value in its one form.
type kind struct {
	help  string
	check func(string) (string, error)
	list  []string // the values, when they are few: for the completion
}

func number(lo, hi int) kind {
	return kind{help: fmt.Sprintf("%d to %d", lo, hi), check: func(s string) (string, error) {
		n, err := strconv.Atoi(s)
		if err != nil || len(s) > 9 || n < lo || n > hi || strconv.Itoa(n) != s {
			return "", fmt.Errorf("a number from %d to %d", lo, hi)
		}
		return s, nil
	}}
}

func oneOf(help string, names ...string) kind {
	return kind{help: help, list: names, check: func(s string) (string, error) {
		if !slices.Contains(names, s) {
			return "", errors.New("one of " + strings.Join(names, ", "))
		}
		return s, nil
	}}
}

func match(re, say string) kind {
	r := regexp.MustCompile(re)
	return kind{help: say, check: func(s string) (string, error) {
		if !r.MatchString(s) {
			return "", errors.New(say)
		}
		return s, nil
	}}
}

var (
	labelRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$`)
	spanRe  = regexp.MustCompile(`^([1-9][0-9]{0,2})(min|h|d)$`)
)

func plainAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, false
	}
	return a, true
}

func isName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

func checkHost(s string) (string, error) {
	if a, ok := plainAddr(s); ok {
		return a.String(), nil
	}
	// a word of digits and dots that is no address is a mistyped address, not a name
	if strings.Trim(s, "0123456789.") == "" || !isName(s) {
		return "", errors.New("a host name or an IP address of one host")
	}
	return strings.ToLower(s), nil
}

func checkPrefix(s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", errors.New("an address with its prefix length, like 192.0.2.5/24")
	}
	if _, ok := plainAddr(p.Addr().String()); !ok || p.Bits() == 0 || p.Addr().IsLoopback() {
		return "", errors.New("an address of one host with its prefix length, like 192.0.2.5/24")
	}
	return p.String(), nil
}

func checkTarget(s string) (string, error) {
	if !strings.Contains(s, "/") {
		return checkHost(s)
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p.Addr().IsMulticast() || p.Addr().BitLen()-p.Bits() > 8 {
		return "", fmt.Errorf("a host, or a network of at most %d addresses (/24, or /120 for IPv6)", MaxScanHosts)
	}
	return p.Masked().String(), nil
}

func checkSources(s string) (string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, ok := plainAddr(f)
			if !ok {
				return "", errors.New("networks separated by commas, like 192.0.2.0/24,198.51.100.7/32")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 || p.Addr().Is4In6() || p.Addr().IsMulticast() {
			return "", errors.New("a network of everybody is not taken")
		}
		out = append(out, p.Masked().String())
	}
	if len(out) > 16 {
		return "", errors.New("at most 16 networks")
	}
	return strings.Join(out, ","), nil
}

type portRange struct{ lo, hi int }

func parsePorts(s string) ([]portRange, error) {
	bad := errors.New("ports from 1 to 65535, like 22,443,5060-5063")
	var out []portRange
	for _, f := range strings.Split(s, ",") {
		a, b, two := strings.Cut(f, "-")
		if !two {
			b = a
		}
		lo, e1 := strconv.Atoi(a)
		hi, e2 := strconv.Atoi(b)
		if e1 != nil || e2 != nil || lo < 1 || hi > 65535 || hi < lo || strconv.Itoa(lo) != a || strconv.Itoa(hi) != b {
			return nil, bad
		}
		out = append(out, portRange{lo, hi})
	}
	slices.SortFunc(out, func(a, b portRange) int { return cmp.Compare(a.lo, b.lo) })
	n := 0
	for i, r := range out {
		if i > 0 && r.lo <= out[i-1].hi {
			return nil, errors.New("a port is there twice")
		}
		n += r.hi - r.lo + 1
	}
	if n > MaxScanPorts {
		return nil, fmt.Errorf("at most %d ports in one run", MaxScanPorts)
	}
	return out, nil
}

func checkPorts(s string) (string, error) {
	rs, err := parsePorts(s)
	if err != nil {
		return "", err
	}
	var out []string
	for _, r := range rs {
		if r.lo == r.hi {
			out = append(out, strconv.Itoa(r.lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", r.lo, r.hi))
		}
	}
	return strings.Join(out, ","), nil
}

// Ports is a checked list of ports, one by one.
func Ports(s string) ([]int, error) {
	rs, err := parsePorts(s)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, r := range rs {
		for p := r.lo; p <= r.hi; p++ {
			out = append(out, p)
		}
	}
	return out, nil
}

// Hosts is how many addresses a checked target names.
func Hosts(target string) int {
	p, err := netip.ParsePrefix(target)
	if err != nil {
		return 1
	}
	return 1 << (p.Addr().BitLen() - p.Bits())
}

func checkScan(a map[string]string) error {
	ports, err := Ports(a["ports"])
	if err != nil {
		return err
	}
	n, hosts := len(ports), Hosts(a["target"])
	if a["udp"] != "" {
		if n > MaxUDPScanPorts || n*hosts > MaxUDPProbes {
			return fmt.Errorf("a UDP scan is slow on purpose: at most %d ports, and at most %d hosts times ports", MaxUDPScanPorts, MaxUDPProbes)
		}
		return nil
	}
	if n*hosts > MaxScanProbes {
		return fmt.Errorf("a scan is at most %d hosts times ports: take fewer of one of them", MaxScanProbes)
	}
	return nil
}

var timeForms = []string{"2006-01-02", "2006-01-02T15:04", "2006-01-02T15:04:05"}

// Moment is a checked time: a point (UTC), or how long ago.
func Moment(s string, now time.Time) (time.Time, error) {
	if m := spanRe.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return now.Add(-time.Duration(n) * map[string]time.Duration{"min": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]), nil
	}
	for _, f := range timeForms {
		if t, err := time.Parse(f, s); err == nil && t.Year() >= 2000 && t.Year() < 2100 {
			return t, nil
		}
	}
	return time.Time{}, errors.New("a time in UTC like 2026-12-23T10:00, or how long ago: 10min, 2h, 3d")
}

func checkMoment(s string) (string, error) {
	_, err := Moment(s, time.Now())
	return s, err
}

func checkClock(s string) (string, error) {
	if _, err := time.Parse(timeForms[2], s); err != nil {
		return "", errors.New("the time in UTC like 2026-12-23T10:00:00")
	}
	return checkMoment(s)
}

func checkUser(s string) (string, error) {
	if auth.CheckName(s) != nil {
		return "", errors.New("a user name: lower case letters, digits, '_' and '-'")
	}
	return s, nil
}

func checkNames(s string) (string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		h, err := checkHost(f)
		if err != nil {
			return "", errors.New("host names and addresses separated by commas")
		}
		out = append(out, h)
	}
	if len(out) > 16 {
		return "", errors.New("at most 16 names")
	}
	return strings.Join(out, ","), nil
}

// CheckKind checks one value as the console checks an argument of that kind.
func CheckKind(name, s string) (string, error) { return kinds[name].check(s) }

var kinds = map[string]kind{
	"service":  oneOf("a service", serviceNames(func(Service) bool { return true })...),
	"restarts": oneOf("a service", serviceNames(func(s Service) bool { return s.Restart })...),
	"lines":    number(1, 5000),
	"count":    number(1, 20),
	"seconds":  number(1, MaxCaptureSeconds),
	"version":  number(1, 999999999),
	"segments": number(0, 100000),
	"port":     number(1, 65535),
	"index":    number(1, 100),
	"hours":    number(1, int(support.MaxWindow/time.Hour)),
	"call-id":  match(`^[!-~]{1,255}$`, "the Call-ID of a call"),
	"seen": {help: "the seen mark of the session, as media sessions shows it", check: func(s string) (string, error) {
		if !relay.ValidSeen(s) {
			return "", errors.New("the seen mark of the session, as media sessions shows it")
		}
		return s, nil
	}},
	"session": {help: "the Call-ID of a session", check: func(s string) (string, error) {
		if !relay.ValidCallID(s) {
			return "", errors.New("the Call-ID of a session")
		}
		return s, nil
	}},
	"code":   oneOf("the answer to new calls", "480", "503"),
	"moment": {help: "2026-12-23T10:00 (UTC), 10min, 2h, 3d", check: checkMoment},
	"clock":  {help: "2026-12-23T10:00:00 (UTC)", check: checkClock},
	"host":   {help: "a name or an IP address", check: checkHost},
	"address": {help: "an IP address", check: func(s string) (string, error) {
		a, ok := plainAddr(s)
		if !ok {
			return "", errors.New("an IP address of one host")
		}
		return a.String(), nil
	}},
	"prefix":    {help: "192.0.2.5/24", check: checkPrefix},
	"sources":   {help: "192.0.2.0/24,198.51.100.7/32", check: checkSources},
	"target":    {help: "a host, or a network up to /24", check: checkTarget},
	"ports":     {help: "22,443,5060-5063", check: checkPorts},
	"names":     {help: "names and addresses with commas", check: checkNames},
	"user":      {help: "a user of the web interface", check: checkUser},
	"link":      match(`^[a-z][a-z0-9_.-]{0,14}$`, "the name of a link: see show links"),
	"trunk":     match(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`, "the name of a trunk"),
	"disk":      match(`^(sd[a-z]{1,2}|vd[a-z]{1,2}|nvme[0-9]{1,2}n[0-9]{1,2})$`, "the name of a disk, like sdb: see logdisk list"),
	"file":      match(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(\.[A-Za-z0-9_-]{1,32}){0,4}$`, "the name of a file in the top folder of the medium: letters, digits, '.', '_' and '-'"),
	"layout":    match(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, "a keyboard layout: see console keyboard list"),
	"notice":    match(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$`, "a name from the list"),
	"protocol":  oneOf("the protocol", "tcp", "udp", "icmp"),
	"transport": oneOf("the transport", "udp", "tcp", "tls"),
	"record":    oneOf("what to look up", "address", "srv", "naptr", "mx", "txt", "name"),
}

// Service is a service of the SBC as the console names it.
type Service struct {
	Name, Unit, What string
	Restart          bool
	// Calls says what a restart does to calls.
	Calls string
}

// Services is what show services, show logs and service restart know: nothing else of the host is named.
var Services = []Service{
	{"api", "osbc-api.service", "the web interface and the API", true, "the web interface is away for a few seconds; calls go on"},
	{"signalling", "kamailio.service", "the signalling of the calls (SIP)", true, "calls that are up go on. The restart waits for those that are being set up: 20 seconds, longer for emergency calls, 150 seconds at most. THOSE THAT ARE NOT ANSWERED BY THEN ARE CUT, and new calls other than emergency calls are refused meanwhile"},
	{"media", "rtpengine.service", "the audio of the calls", true, "THE AUDIO OF EVERY CALL IS CUT, and nothing ends the calls. The signalling restarts with it. On a pair, use ha switchover first"},
	{"keepcalls", "osbc-keepcalls.service", "copies the calls that are up, so that a restart keeps them", true, "calls go on"},
	{"media-restart", "osbc-relay-restart.service", "restarts the audio and the signalling together", false, ""},
	{"ha", "osbc-ha.service", "the pair of nodes", true, "an active node hands the calls to its standby while it stops"},
	{"apply", "osbc-apply.service", "puts a configuration into force", false, ""},
	{"firewall", "osbc-firewall.service", "the firewall rules", false, ""},
	{"maintenance", "osbc-maint.service", "quiesce and resume", false, ""},
	{"files", "osbc-files.service", "the files uploaded in the web interface", false, ""},
	{"upgrade", "osbc-upgrade-web.service", "the upgrade from the web interface", false, ""},
	{"upgrade-recover", "osbc-upgrade-recover.service", "ends an interrupted upgrade at boot", false, ""},
	{"first-boot", "osbc-firstboot.service", "the first configuration", false, ""},
	{"console", "osbc-console.socket", "this console", false, ""},
	{"logfwd", "osbc-logfwd.service", "sends the journal to a collector", true, "calls go on"},
	{"support", "osbc-support.service", "makes the support bundle", false, ""},
	{"lost", "osbc-lost.service", "routing by location", true, "emergency calls that are routed by location use their fallback for a few seconds"},
	{"i3log", "osbc-i3log.service", "the log of the emergency calls", true, "calls go on"},
	{"msrp", "osbc-msrp.service", "the text of the calls", true, "THE TEXT SESSIONS OF THE CALLS END; the audio goes on"},
	{"siprec", "osbc-siprec.service", "the recording client", true, "the recordings that run end; calls go on"},
	{"dialog", "osbc-dialog.service", "the events of the calls", true, "calls go on"},
	{"cdr", "osbc-cdr.service", "the call detail records", true, "calls go on"},
	{"trace", "osbc-trace.service", "the SIP trace", true, "a trace that runs ends; calls go on"},
	{"snmp", "osbc-snmp.service", "the SNMP agent for a monitoring system", true, "calls go on"},
	{"crl", "osbc-crl-install.service", "the revocation lists", false, ""},
	{"sessions", "valkey.service", "the sessions of the pair", false, ""},
	{"time", "chronyd.service", "the clock", true, "calls go on"},
}

func serviceNames(f func(Service) bool) []string {
	var out []string
	for _, s := range Services {
		if f(s) {
			out = append(out, s.Name)
		}
	}
	return out
}

// ServiceByName finds a service the console names.
func ServiceByName(name string) (Service, bool) {
	for _, s := range Services {
		if s.Name == name {
			return s, true
		}
	}
	return Service{}, false
}

func checkGateway(a map[string]string) error {
	g := a["gateway"]
	if g == "" {
		return nil
	}
	p, err := netip.ParsePrefix(a["address"])
	if err != nil {
		return err
	}
	if gw := netip.MustParseAddr(g); !p.Contains(gw) || gw == p.Addr() {
		return errors.New("the gateway must be another address of the same network")
	}
	return nil
}

func checkCollector(a map[string]string) error {
	if (a["certificate"] == "") != (a["key"] == "") {
		return errors.New("a client certificate and its key go together")
	}
	return nil
}

func checkPortCheck(a map[string]string) error {
	if a["udp"] != "" && a["tls"] != "" {
		return errors.New("udp and tls do not go together")
	}
	return nil
}
