// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-api is the SBC's management plane: serve runs the HTTPS API (docs/API.md), and the user subcommands are what the host's
// operator uses to make the first administrator or to reset a password nobody on the network can (they need the service stopped, and
// every one of them is an audit record).
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auditfwd"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/gui"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	i3service "github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
	"github.com/tftsr-llc/tftsr-osbc/internal/sso"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

// version is the version of this build: buildinfo.Version, set at link time.
var version = buildinfo.Version

const (
	defaultStateDir      = "/var/lib/osbc"
	defaultConfigDir     = "/var/lib/osbc/config"
	defaultSpoolDir      = "/var/spool/osbc-apply"
	defaultAlarmChannels = "/etc/osbc-api/alarms.json"
	drainTime            = 30 * time.Second
	flushTime            = 10 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit status: 0 done, 1 failed, 2 bad usage.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-api serve -listen HOST:PORT -cert FILE -key FILE -allow CIDR[,CIDR...] [-state-dir DIR] [-audit-key-file FILE] [-syslog-addr HOST:PORT [-syslog-ca FILE] [-syslog-cert FILE -syslog-key FILE]]")
		out(stderr, "       osbc-api user create|reset|delete|list [-name NAME] [-role ROLE] [-state-dir DIR] [-audit-key-file FILE]   (the password on standard input)")
		out(stderr, "       osbc-api first-config -file FILE   (what the installer left; run by osbc-firstboot.service)")
		out(stderr, "       osbc-api cert request|self-signed [-key FILE] [-name NAME[,NAME...]] [-config-dir DIR]   (the request or the certificate on standard output)")
		out(stderr, "       osbc-api cert check [-cert FILE] [-key FILE] [-name NAME[,NAME...]] [-config-dir DIR]")
		out(stderr, "       osbc-api config export|versions|state|import [-host-settings] [-check]|rollback -version N|set-address -link LINK -address ADDRESS/LENGTH [-gateway ADDRESS]|set-web -address ADDRESS -port N|web-allow -sources NETWORKS|confirm|back|load-tls   (for the console of the SBC)")
		out(stderr, "       osbc-api version")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return usage()
		}
		if err := buildinfo.CheckSource(buildinfo.SourceURL); err != nil {
			out(stderr, "osbc-api: this build does not offer its source (AGPL-3.0-only, section 13):", err.Error())
			return 1
		}
		b, err := license.CurrentBuild()
		if err != nil {
			out(stderr, "osbc-api: this build's version and release date are not valid:", err.Error())
			return 1
		}
		// a release date more than two days ahead of the clock is a typo that would keep a build the license does not cover inside its grace period
		// for years (two days of slack: other time zones). A date in the past cannot be told from a rebuild of an old release.
		if !b.Released.IsZero() && b.Released.After(time.Now().UTC().AddDate(0, 0, 2)) {
			out(stderr, "osbc-api: the release date", buildinfo.ReleaseDate, "is in the future: a release build carries the day it was released")
			return 1
		}
		out(stdout, "osbc-api", version)
		if buildinfo.ReleaseDate == "" {
			out(stdout, "released: (development build: the period of a perpetual license is not checked)")
		} else {
			out(stdout, "released:", buildinfo.ReleaseDate)
		}
		if buildinfo.TestRelease == "1" {
			out(stdout, "test release: it can carry the keys of development and is not for an SBC in service")
		}
		out(stdout, "license:", buildinfo.SPDX)
		out(stdout, "source code:", buildinfo.SourceURL)
		return 0
	case "serve":
		return serve(ctx, args[1:], stdout, stderr, usage)
	case "first-config":
		return firstConfig(args[1:], stdout, stderr, usage)
	case "user":
		return userCommand(args[1:], stdin, stdout, stderr, usage)
	case "cert":
		return certCommand(args[1:], stdout, stderr, usage)
	case "config":
		return configCommand(ctx, args[1:], stdin, stdout, stderr, usage)
	}
	return usage()
}

// ---- serve ---------------------------------------------------------------------------------------

// hostOwns says whether the address is one of this machine's interfaces.
func hostOwns(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, x := range addrs {
		if ipn, ok := x.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// listenAddr checks that the management plane binds one specific address of this host: a wildcard (in any spelling, an IPv4-mapped
// one included) would answer on every interface, the service NICs among them.
func listenAddr(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("-listen must be ADDRESS:PORT: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Unmap().IsUnspecified() || ip.Zone() != "" {
		return "", errors.New("-listen must name one specific IP address of the management interface, not a name or a wildcard")
	}
	if !hostOwns(ip.Unmap()) {
		return "", errors.New("-listen is not an address of this host")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return "", errors.New("-listen has a bad port")
	}
	return s, nil
}

// Narrowest-width rules for the access list: a network wider than these is "anyone" for practical purposes.
const (
	minAllowBits4 = 8
	minAllowBits6 = 32
)

func parseAllow(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			p = p.Masked()
			if p.Addr().Is4In6() && p.Bits() >= 96 { // an IPv4 network written in mapped form
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			if (p.Addr().Is4() && p.Bits() < minAllowBits4) || (p.Addr().Is6() && p.Bits() < minAllowBits6) {
				return nil, fmt.Errorf("-allow: %s is wider than a management network should be (at least /%d for IPv4, /%d for IPv6)", f, minAllowBits4, minAllowBits6)
			}
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("-allow: %q is not an address or a network", f)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	if len(out) == 0 {
		return nil, errors.New("-allow needs at least one network (the management plane answers nobody by default)")
	}
	return out, nil
}

func serve(ctx context.Context, args []string, stdout, stderr io.Writer, usage func() int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	if _, err := license.VendorKey(); err != nil { // a build with a bad vendor key stops here, not at the first request that asks about the license
		out(stderr, "osbc-api:", err)
		return 1
	}
	fs := flag.NewFlagSet("osbc-api serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "", "the management address and port")
	certFile := fs.String("cert", "", "the server certificate (PEM)")
	keyFile := fs.String("key", "", "the server's private key (PEM, mode 0600)")
	allow := fs.String("allow", "", "the networks that may use the management plane")
	state := fs.String("state-dir", defaultStateDir, "the directory of the user store and the audit log")
	keyPath := fs.String("audit-key-file", audit.DefaultKeyFile, "the audit log's key file")
	cfgDir := fs.String("config-dir", defaultConfigDir, "the directory of the configuration store (running, candidate, history)")
	root := fs.String("root", "", "single-process mode: install the generated configuration under this directory from this process (it must then run as root; for tests and development)")
	licenseStatus := fs.String("license-status", license.DefaultStatusFile, "the license state the root publisher writes (shown by the status route; the service cannot work out the host id itself)")
	clockAckDir := fs.String("clock-ack-spool", license.DefaultAckDir, "the directory in which requests to acknowledge a license clock rollback are left for the root helper (osbc-license publish)")
	ssoDir := fs.String("sso-dir", "/etc/osbc-api/sso", "the directory that holds the files the single sign-on settings name (client secret, service account password, CA certificates); the settings themselves are in the state directory (docs/SSO.md)")
	consoleSpool := fs.String("console-spool", spool.Dir, "the directory in which the console of the SBC leaves its records for the audit log")
	filesNetSpool := fs.String("files-net-spool", "/var/spool/osbc-files-net", "the directory in which requests are left for the root helper that reads the peer's BMC over the network (osbc-files -net); a host without it cannot read a GUID that way")
	filesSpool := fs.String("files-spool", "/var/spool/osbc-files", "the directory in which requests are left for the root helper that puts certificates, keys and credentials on the host (osbc-files); a host without it has no file upload")
	upgradeSpool := fs.String("upgrade-spool", "/var/spool/osbc-upgrade", "the directory in which release images are staged and requests are left for the root helper (osbc-upgrade-web); a host without it has no upgrade from the web")
	maintSpool := fs.String("maint-spool", "/var/spool/osbc-maint", "the directory in which quiesce and resume requests are left for the root helper (osbc-maint)")
	maintRecord := fs.String("maint-record", filepath.Join(maint.DefaultStateDir, maint.RecordFile), "what the maintenance helper last recorded")
	spoolDir := fs.String("apply-spool", defaultSpoolDir, "the directory in which requests to apply a configuration are left for the root helper (osbc-apply)")
	alarmFile := fs.String("alarm-channels", defaultAlarmChannels, "the file that says where alarms are delivered (syslog and webhook channels; none when the file is absent)")
	crlFetchFile := fs.String("crl-fetch-file", "/run/osbc-crl/fetch.json", "what the fetcher of the revocation lists published (alarms are raised from it)")
	ocspInstallFile := fs.String("ocsp-install-file", ocsp.InstallStatus, "what the installer of the OCSP answers published (alarms are raised from it)")
	crlInstallFile := fs.String("crl-install-file", "/run/osbc-crl-installed/status.json", "what the installer of the revocation lists published (alarms are raised from it)")
	i3File := fs.String("i3-status-file", "/run/osbc-i3log/status.json", "the status of the i3 logging service (osbc-i3log), from which the i3log.* alarms are raised when the configuration has i3 logging")
	siprecURL := fs.String("siprec-control", "http://"+config.SIPRECControl, "the control address of the recording client (osbc-siprec), which the recordings routes ask when the configuration has a siprec section")
	cdrDir := fs.String("cdr-dir", "/var/lib/osbc-cdr", "the store of the call detail records (osbc-cdr writes it; this service only reads it)")
	supportSpool := fs.String("support-spool", support.DefaultSpool, "the directory in which requests for a support bundle are left for the root helper (osbc-support); a host without it has none")
	supportState := fs.String("support-state", support.DefaultState, "the directory in which that helper leaves the bundle and its status")
	traceSock := fs.String("trace-sock", trace.SocketPath, "the socket of the trace service (osbc-trace, docs/TRACE.md)")
	mediaFile := fs.String("media-filter-status-file", mediafw.StatusPath, "the status of the media filter (osbc-mediafw), from which the media.dropped and media.filter alarms are raised")
	cdrFile := fs.String("cdr-status-file", cdr.StatusFile, "the status of the call detail record service (osbc-cdr), from which the cdr.* alarms are raised")
	siprecFile := fs.String("siprec-status-file", config.SIPRECStatusFile, "the status of the recording client (osbc-siprec), from which the siprec.* alarms are raised when the configuration has a siprec section")
	snmpFile := fs.String("snmp-status-file", snmpagent.StatusFile, "the status of the SNMPv3 agent (osbc-snmp), from which the snmp.* alarms are raised when the configuration has an snmp section")
	snmpState := fs.String("snmp-state-file", snmpagent.SnapshotFile, "where the state of the SBC is written for the SNMPv3 agent, while the configuration has an snmp section")
	msrpFile := fs.String("msrp-status-file", "/run/osbc-msrp/status.json", "the status of the MSRP relay (osbc-msrp), from which the msrp.* alarms are raised when the configuration has an msrp section")
	haFile := fs.String("ha-status-file", "/run/osbc-ha/status.json", "the conditions of the HA service (osbc-ha), from which the ha.* alarms are raised on a node in a pair")
	haUser := fs.String("ha-user", "osbc-ha", "the user of the HA service: the replication of the configuration talks to the programs of that user only (empty: no replication)")
	haCtlSock := fs.String("ha-control-socket", "/run/osbc-ha-sync/control.sock", "the socket on which osbc-ha takes the switchover and the takeover command")
	haSyncSock := fs.String("ha-sync-socket", "/run/osbc-ha-sync/sync.sock", "the socket on which osbc-ha takes this service's offers for the standby")
	replicaSock := fs.String("replica-socket", "/run/osbc-replica/replica.sock", "the socket this service serves to osbc-ha for what the active node pushes to this node when it is the standby")
	sigFile := fs.String("sigstatus-file", sigstatus.DefaultFile, "the state of the signalling service and the media relay, published by osbc-sigstatus (alarms are raised from it)")
	sysAddr := fs.String("syslog-addr", "", "forward the audit log to this collector (HOST:PORT, RFC 5424 over TLS)")
	sysName := fs.String("syslog-server-name", "", "the name the collector's certificate must have (the host of -syslog-addr by default)")
	sysCA := fs.String("syslog-ca", "", "the CAs that sign the collector's certificate (PEM; the system's by default)")
	sysCert := fs.String("syslog-cert", "", "the client certificate for a collector that asks for one (PEM)")
	sysKey := fs.String("syslog-key", "", "the client certificate's private key (PEM, mode 0600)")
	sysState := fs.String("syslog-state", "", "where the position that was forwarded is kept (the state directory's forward.state by default)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *allow == "" {
		return usage()
	}
	addr, err := listenAddr(*listen)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 2
	}
	prefixes, err := parseAllow(*allow)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 2
	}
	cert, err := api.LoadCertificate(*certFile, *keyFile)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	if *sysAddr == "" && (*sysName != "" || *sysCA != "" || *sysCert != "" || *sysKey != "" || *sysState != "") {
		out(stderr, "osbc-api: the -syslog-* options need -syslog-addr")
		return 2
	}
	st, err := openStores(*state, *keyPath)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	defer st.close()
	var applier cfgstore.Applier
	if *root != "" {
		applier = cfgstore.NewSystemApplier(*root)
	} else {
		client := &applyspool.Client{Dir: *spoolDir}
		if err := client.Check(); err != nil {
			out(stderr, "osbc-api:", err)
			return 1
		}
		applier = client
	}
	cs, err := cfgstore.Open(*cfgDir, applier)
	if err != nil {
		out(stderr, "osbc-api:", holdHint(err))
		return 1
	}
	defer func() { _ = cs.Close() }()
	files := filesClientOf(*filesSpool)
	cs.SetOwnUUID(ownUUIDOf(files))
	eng, err := alarm.New(filepath.Join(*state, "alarms.json"), nil)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	maintenance := maintenanceOf(*maintSpool, *maintRecord, stderr)
	pc, pok := cs.Running()
	cdrs, err := openCDR(*state, *cdrDir, peerNodeName(pc, pok), cs.Running)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	defer cdrs.close()
	cdrs.logf = func(f string, a ...any) { _, _ = fmt.Fprintf(stderr, f+"\n", a...) }
	cdrs.start(ctx, cdrMaintainEvery)
	gate := freeze.New(buildinfo.Version, func() bool { return freeze.FileThere(freeze.File) }, time.Now, filepath.Join(*state, "peer-release.json"))
	cs.SetFrozen(func(paired bool) bool { return gate.State(paired).Frozen })
	replConds := replicationOffConds(cs.Running)
	if *haUser != "" {
		var stopRepl func()
		replConds, stopRepl = startReplication(ctx, cs, replicationOpts{signalling: func() (sigstatus.Status, error) { return sigstatus.Read(*sigFile, time.Now()) }, statusFile: *haFile, syncSock: *haSyncSock, ctlSock: *haCtlSock, replicaSock: *replicaSock, haUser: *haUser, alarms: eng, maint: maintenance, cdrSource: cdrs.source, cdrAdopt: cdrs.adopt, cdrWalk: cdrs.local.Walk, cdrLack: cdrs.peer.Lack, cdrOld: cdrs.adoptOld, cdrOwn: cdrs.own, cdrGive: cdrs.give, freeze: gate, auth: st.auth, record: func(e audit.Event) error { _, err := st.log.Append(e); return err }, uidOf: uidOf, dialogs: func() (int, time.Time, bool) {
			return ownDialogs(func() (sigstatus.Status, error) { return sigstatus.Read(*sigFile, time.Now()) })
		},
			logf: func(f string, a ...any) { out(stderr, fmt.Sprintf(f, a...)) }})
		defer stopRepl()
		// the recording service of a pair records only on the active node (its list of marked calls is on both)
		go runRecordingRole(ctx, func() bool { c, ok := cs.Running(); return ok && c.HA != nil && c.SIPREC != nil },
			newReplicationRole(replicationOpts{statusFile: *haFile, haUser: *haUser, uidOf: uidOf}), (&siprec.ControlClient{Base: *siprecURL}).SetRole)
	}
	var fwd *auditfwd.Forwarder
	if *sysAddr != "" {
		stateFile := *sysState
		if stateFile == "" {
			stateFile = filepath.Join(*state, "forward.state")
		}
		if fwd, err = auditfwd.New(st.log, auditfwd.Config{Addr: *sysAddr, ServerName: *sysName, CAFile: *sysCA, CertFile: *sysCert, KeyFile: *sysKey, StateFile: stateFile}); err != nil {
			out(stderr, "osbc-api:", err)
			return 2
		}
	}
	// The alarms are kept in the state directory. They go to the channels of the channels file (-alarm-channels) and, when there is a collector
	// for the audit log (-syslog-addr), to it as well, as the channel "syslog" (RFC 5424 over TLS). With no channel nothing is delivered
	// and the events are dropped as they are made, so the queue does not fill.
	host, _ := os.Hostname()
	channels, err := alarm.LoadChannels(*alarmFile, host, version, *state)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 2
	}
	if *sysAddr != "" {
		for _, c := range channels {
			if c.Name == alarm.CollectorChannel {
				out(stderr, "osbc-api: the channels file:", alarm.ErrCollectorName)
				return 2
			}
		}
		sl, err := alarm.NewSyslog(alarm.SyslogConfig{Addr: *sysAddr, ServerName: *sysName, CAFile: *sysCA, CertFile: *sysCert, KeyFile: *sysKey})
		if err != nil {
			out(stderr, "osbc-api:", err)
			return 2
		}
		channels = append(channels, alarm.Channel{Name: alarm.CollectorChannel, Sink: sl, Close: sl.Close})
	}
	names := make([]string, len(channels))
	for i, c := range channels {
		names[i] = c.Name
	}
	eng.SetLogf(func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) })
	eng.Register(names...)
	alarm.ClearStaleHeartbeats(eng, channels, func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) })
	actx, acancel := context.WithCancel(context.WithoutCancel(ctx))
	var alarmWG sync.WaitGroup
	pushers := 0
	for _, c := range channels {
		if c.Metrics != nil {
			pushers++
		}
		if c.Heartbeat != nil && c.HeartbeatEvery > 0 {
			pushers++
		}
	}
	alarmWG.Add(1 + len(channels) + pushers) // before the goroutine that waits for them is started
	alarmDone := make(chan struct{})
	go func() { alarmWG.Wait(); close(alarmDone) }()
	defer func() {
		select { // the delivery goroutines have stopped before a connection is closed
		case <-alarmDone:
		case <-time.After(30 * time.Second):
		}
		for _, c := range channels {
			if c.Close != nil {
				c.Close()
			}
		}
	}()
	defer acancel()
	go func() {
		defer alarmWG.Done()
		alarm.RunRepeat(actx, eng, time.Minute)
	}()
	var metricsSource atomic.Pointer[map[string]func(host string) []byte] // by format; set when the server exists
	for _, c := range channels {
		go func() {
			defer alarmWG.Done()
			alarm.Run(actx, eng, c.Sink, c.Name, 5*time.Second)
		}()
		if c.Heartbeat != nil && c.HeartbeatEvery > 0 {
			go func() {
				defer alarmWG.Done()
				alarm.RunHeartbeat(actx, eng, c, host, func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) })
			}()
		}
		if c.Metrics != nil {
			go func() {
				defer alarmWG.Done()
				pushMetrics(actx, eng, c, host, &metricsSource, func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) })
			}()
		}
	}
	ssoMgr, err := sso.NewManager(sso.Options{Path: filepath.Join(*state, "sso.json"), SecretDir: *ssoDir, Logf: func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) }})
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	api.AuditConfigEvents(cs, st.log, func(f string, a ...any) { out(stderr, fmt.Sprintf(f, a...)) })
	records := &consoleTrouble{now: time.Now}
	srv, err := api.New(api.Deps{ConsoleRecords: records.lines, SSO: ssoMgr, GUI: gui.HandlerFraming(grafanaOriginOf(cs.Running)), GrafanaURL: grafanaBaseOf(cs.Running), DemoHistory: demoHistoryOf(cs.Running), CDR: cdrs.stores, Trace: trace.NewClient(*traceSock), IsTrunk: isTrunkOf(cs.Running), Freeze: freezeOf(gate, cs.Running), CDRStatus: func() (cdr.Status, error) { return cdr.ReadStatus(*cdrFile, time.Now()) }, MediaFilter: mediaFilterOf(cs.Running, *mediaFile), Switchover: switchoverOf(cs.Running, *haCtlSock, *haUser, uidOf, ha.AskSwitchover), Takeover: switchoverOf(cs.Running, *haCtlSock, *haUser, uidOf, ha.AskTakeover), Maintenance: maintenance, PeerMaintenance: peerMaintenanceOf(*haSyncSock, *haUser, uidOf, ha.LocalCall), Upgrade: upgradeStagerOf(*upgradeSpool), Support: supportClientOf(*supportSpool, *supportState), Files: files, FilesNet: filesClientOf(*filesNetSpool), ChannelsFile: *alarmFile, ChannelsState: *state, FileInUse: inUseAny(func() []any { return []any{ssoMgr.Settings()} }, fileInUseBy(cs), channelsName(*alarmFile)), Auth: st.auth, BootOpen: bootOpen, NotChecked: func() []string { return spool.ReadTrouble(spool.TroubleFile) }, NotTakenBack: func() []string { return spool.ReadTrouble(spool.StuckFile) }, RevertWaiting: cs.RevertWaiting, ServicesStale: func() (bool, bool) { return keepcalls.Alarm(cmp.Or(*root, "/"), time.Now()) }, ConsoleWaits: func() string { return spool.Waits(spool.WaitFile) }, UpgradeWaits: func() string { return spool.BeforeUpgrade(spool.WaitFile, cs.Settled) }, SSHKeyUse: sshKeyUse, ConsoleFiles: spool.Files{Captures: spool.CaptureDir, Backups: spool.BackupDir}, AdminKeys: &adminKeys{list: spool.AdminKeysFile, ask: spool.RemoveKeyFile, wait: 15 * time.Second}, Audit: st.log, AuditDir: st.auditDir, AuditKey: st.key, Allow: prefixes, Version: version, Extra: api.ConfigRoutes(cs, func() string { return spool.TakingBack(spool.WaitFile) }), ConfigWarnings: api.RunningWarnings(cs, publishedLicense(*licenseStatus), func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) }), AuditForward: forwardStatus(fwd), Alarms: eng, CertLacks: unnamedManagementVIP(cs.Running, cert), ServedCert: cert, Signalling: func() (sigstatus.Status, error) { return sigstatus.Read(*sigFile, time.Now()) }, HA: haStatus(cs, *haFile), Role: overviewRoleOf(cs.Running, newReplicationRole(replicationOpts{statusFile: *haFile, haUser: *haUser, uidOf: uidOf})), HAInfo: haInfoOf(cs.Running, nodeStatusReader(replicationOpts{statusFile: *haFile, haUser: *haUser, uidOf: uidOf})), I3: i3Status(cs, *i3File), MSRP: msrpStatus(cs, *msrpFile), SIPREC: siprecStatus(cs, *siprecFile), SNMP: snmpStatus(cs, *snmpFile), SNMPApply: cs.ApplySNMP, SNMPRevision: snmpRevision(cs), SNMPTrunks: snmpTrunksOf(cs.Running), Recorder: recorderOf(cs, &siprec.ControlClient{Base: *siprecURL}), Replica: replConds, TLSTrunks: tlsTrunkNames(cs), NamedHosts: namedHosts(cs.Running), CRLContexts: crlContextNames(cs), OCSPCerts: ocspCertNames(cs), OCSPInstall: func() (ocsp.InstallStatusDoc, error) { return ocsp.ReadInstallStatus(*ocspInstallFile, time.Now()) }, CRLFetch: func() (crl.FetchStatus, error) { return crl.ReadFetchStatus(*crlFetchFile, time.Now()) }, CRLInstall: func() (crl.InstallStatus, error) { return crl.ReadInstallStatus(*crlInstallFile, time.Now()) }, Reapply: cs.Reapply, License: publishedLicense(*licenseStatus), SwitchoverConfirmed: confirmedSwitchoverOf(cs.Running, *haCtlSock, *haUser, uidOf, ha.AskSwitchoverConfirmed), AudioAtRisk: audioAtRiskOf(cs.Running, nodeStatusReader(replicationOpts{statusFile: *haFile, haUser: *haUser, uidOf: uidOf}), *sigFile, leftoversOf(maintenance)), Calls: func() (sigstatus.Dialogs, error) { return sigstatus.ReadDialogs(sigstatus.DialogsFile, time.Now()) }, HeldSessions: func() (relay.HeldList, error) { return relay.ReadHeld(relay.HeldFile, time.Now()) }, AckClock: clockAcker(*clockAckDir), DiskPaths: []api.DiskPath{{Name: "state", Path: *state}, {Name: "log", Path: "/var/log"}},
		Logf: func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) }})
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	sources := map[string]func(string) []byte{"influx": srv.InfluxMetrics, "otlp": srv.OTLPMetrics}
	metricsSource.Store(&sources)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	// whatever way serve returns, the requests still running finish (or 30 s pass) before the stores are closed, and what the budgets left
	// out is written; the deferred close of the stores comes after this
	fctx, fcancel := context.WithCancel(context.WithoutCancel(ctx)) // survives ctx: it stops after the stop record is written
	defer fcancel()
	var flushed, ticking, forwarding, syncing <-chan struct{}
	defer func() {
		if syncing != nil {
			select { // the alarms are not written, and the audit log is not read, after the stores close
			case <-syncing:
			case <-time.After(5 * time.Second):
			}
		}
		if ticking != nil {
			select { // the loop that reverts a commit nobody confirmed has stopped before the store closes
			case <-ticking:
			case <-time.After(5 * time.Second):
			}
		}
		if flushed != nil {
			select { // the ticker's last flush lands before the stop record and the close
			case <-flushed:
			case <-time.After(5 * time.Second):
			}
		}
		if !srv.Drain(drainTime) {
			out(stderr, "osbc-api: some requests were still running when the service stopped")
		}
		srv.Flush()
		_, _ = st.log.Append(audit.Event{Actor: "system", Action: "service.stop", Result: audit.ResultOK})
		// the forwarder ran until now, so the records of the requests that were finishing and the stop record are in the log; it stops
		// (a write that is blocked is interrupted), the log is closed only after it has, and what is left is sent in one last bounded pass
		fcancel()
		if forwarding != nil {
			select {
			case <-forwarding:
			case <-time.After(15 * time.Second):
			}
			flushCtx, cancelFlush := context.WithTimeout(context.WithoutCancel(ctx), flushTime)
			defer cancelFlush()
			if err := fwd.Flush(flushCtx); err != nil {
				out(stderr, "osbc-api: the last audit records were not forwarded:", err)
			}
		}
	}()
	if _, err := st.log.Append(audit.Event{Actor: "system", Action: "service.start", Result: audit.ResultOK,
		Detail: map[string]string{"version": version, "listen": ln.Addr().String()}}); err != nil {
		_ = ln.Close()
		out(stderr, "osbc-api:", err)
		return 1
	}
	flushed = srv.Start(ctx)
	if fwd != nil {
		forwarding = fwd.Run(fctx)
	}
	ticking = cs.Run(ctx, time.Second) // reverts a commit that was not confirmed in time, also at the start
	synced := make(chan struct{})
	syncing = synced
	recorded := make(chan struct{})
	go func() {
		defer close(recorded)
		records.run(ctx, *consoleSpool, 0, 2*time.Second, func(e audit.Event) error { _, err := st.log.Append(e); return err }, stderr)
	}()
	go func() { // the alarms that follow the license and the audit log
		defer close(synced)
		defer func() { <-recorded }()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			if err := srv.SyncAlarms(); err != nil {
				out(stderr, "osbc-api: alarms:", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	go publishSNMP(ctx, *snmpState, 5*time.Second, cs.Running, srv.PublishSNMP, func(err error) { out(stderr, "osbc-api: the state for the SNMPv3 agent:", err) })
	out(stdout, "listening on", ln.Addr().String())
	conns := api.NewConnLimit(prefixes, 0) // one for both listeners
	// the management address of a pair, when the running configuration has one: a second listener with the same certificate, access list and handler
	if _, port, err := net.SplitHostPort(addr); err == nil {
		go watchManagementVIP(ctx, vipWatch{
			Running: cs.Running, Port: port, Every: 3 * time.Second,
			Listen: func(ctx context.Context, a string) (net.Listener, error) {
				return (&net.ListenConfig{}).Listen(ctx, "tcp", a)
			},
			Serve: func(ctx context.Context, l net.Listener) error {
				return api.Serve(ctx, conns.Listener(l), api.NewHTTPServer(srv, cert, nil))
			},
			Logf: func(f string, a ...any) { out(stderr, "osbc-api: "+fmt.Sprintf(f, a...)) },
			Named: func(a string) {
				if h, _, err := net.SplitHostPort(a); err == nil && !certNamesAddress(cert, h) {
					out(stderr, "osbc-api: warning: the certificate of the API does not name the management address", h, "(clients that verify it will refuse the connection): issue one that does")
				}
			},
		})
		out(stdout, "the management address of the pair, if the configuration has one, is served too")
	}
	// connections from outside the access list are closed at accept, before any handshake
	if err := api.Serve(ctx, conns.Listener(ln), api.NewHTTPServer(srv, cert, nil)); err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	return 0
}

// ---- stores --------------------------------------------------------------------------------------

type stores struct {
	auth     *auth.Store
	log      *audit.Log
	auditDir string
	key      []byte
}

func (s *stores) close() {
	_ = s.log.Close()
	_ = s.auth.Close()
}

// openStores opens the user store and the audit log under the state directory. Each is owned by one process at a time: while the
// service runs, the host commands cannot open them.
func openStores(stateDir, keyFile string) (*stores, error) {
	key, err := audit.LoadKey(keyFile)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(stateDir, "audit")
	st, err := auth.NewStore(filepath.Join(stateDir, "auth", "auth.json"))
	if err != nil {
		return nil, holdHint(err)
	}
	log, err := audit.Open(dir, key)
	if err != nil {
		_ = st.Close()
		return nil, holdHint(err)
	}
	return &stores{auth: st, log: log, auditDir: dir, key: key}, nil
}

// holdHint says what to do when another process (the service) has the store.
func holdHint(err error) error {
	if strings.Contains(err.Error(), "owns the store") || strings.Contains(err.Error(), "holds the log") {
		return fmt.Errorf("%w: the service is running; stop osbc-api first (the host commands cannot run beside it)", err)
	}
	return err
}

// ---- user ----------------------------------------------------------------------------------------

var plainName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// hostActor names the operator of a host command in the audit log: the user running it, or the one who used sudo (the variable is the
// caller's, so it is used only when it is plain text; whoever can set it can already read the audit key).
func hostActor() string {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if sudo := os.Getenv("SUDO_USER"); plainName.MatchString(sudo) {
		name = sudo
	}
	if !plainName.MatchString(name) {
		name = "uid" + strconv.Itoa(os.Geteuid())
	}
	return "host:" + name
}

func userCommand(args []string, stdin io.Reader, stdout, stderr io.Writer, usage func() int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	if len(args) == 0 {
		return usage()
	}
	sub := args[0]
	if sub != "create" && sub != "reset" && sub != "delete" && sub != "list" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-api user "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the user's name")
	role := fs.String("role", "", "the role: viewer, operator, admin or auditor")
	state := fs.String("state-dir", defaultStateDir, "the directory of the user store and the audit log")
	keyPath := fs.String("audit-key-file", audit.DefaultKeyFile, "the audit log's key file")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage()
	}
	if sub != "list" && *name == "" || sub == "create" && *role == "" {
		return usage()
	}
	var password string
	if sub == "create" || sub == "reset" {
		line, _ := bufio.NewReader(io.LimitReader(stdin, 1024)).ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			out(stderr, "osbc-api: the password is read from standard input (one line)")
			return 1
		}
		password = line
	}
	st, err := openStores(*state, *keyPath)
	if err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	defer st.close()
	if err := st.log.Ready(); err != nil {
		out(stderr, "osbc-api:", err)
		return 1
	}
	// the record is checked before anything is changed: a change that cannot be recorded is not made
	probe := audit.Event{Actor: hostActor(), Source: "local", Action: "cli.users." + sub, Target: *name, Result: audit.ResultOK}
	if sub == "create" {
		probe.Detail = map[string]string{"role": *role}
	}
	if err := audit.Check(probe); err != nil {
		out(stderr, "osbc-api: nothing was changed:", err)
		return 1
	}
	var opErr error
	switch sub {
	case "create":
		opErr = st.auth.CreateUser(auth.System, *name, auth.Role(*role), password)
	case "reset":
		opErr = st.auth.ResetPassword(auth.System, *name, password)
	case "delete":
		opErr = st.auth.DeleteUser(auth.System, *name)
	case "list":
		us, err := st.auth.Users(auth.System)
		opErr = err
		for _, u := range us {
			out(stdout, u.Name, u.Role, "must_change_password="+strconv.FormatBool(u.MustChange))
		}
	}
	ev := audit.Event{Actor: hostActor(), Source: "local", Action: "cli.users." + sub, Target: *name, Result: audit.ResultOK}
	if sub == "create" {
		ev.Detail = map[string]string{"role": *role}
	}
	if opErr != nil {
		ev.Result = audit.ResultError
		ev.Detail = map[string]string{"reason": audit.SafeText(opErr.Error(), 200)}
	}
	if _, aerr := st.log.Append(ev); aerr != nil {
		out(stderr, "osbc-api: the change could not be recorded in the audit log:", aerr)
		return 1
	}
	if opErr != nil {
		out(stderr, "osbc-api:", opErr)
		return 1
	}
	return 0
}

// forwardStatus adapts the forwarder's status for the status route; nil when nothing is forwarded.
func forwardStatus(f *auditfwd.Forwarder) func() api.ForwardStatus {
	if f == nil {
		return nil
	}
	return func() api.ForwardStatus {
		s := f.Status()
		return api.ForwardStatus{Acked: s.Acked, Head: s.Head, Connected: s.Connected, Error: s.LastError}
	}
}

// publishedLicense reads the license state that the root publisher (osbc-license publish) wrote. The service cannot derive the host id
// (the hardware id is readable by root only), so it could not tell which license is for this host. A state that is missing or stale is
// "unknown": the status then says that, and not a state that may no longer be true.
func publishedLicense(file string) func() api.LicenseStatus {
	return func() api.LicenseStatus {
		p, err := license.ReadPublished(file, time.Now())
		if err != nil {
			return api.LicenseStatus{State: "unknown"}
		}
		l := api.LicenseStatus{State: string(p.State), Edition: p.Edition, MaxSessions: p.MaxSessions, Unlimited: p.Unlimited, Expires: p.Expires, GraceEnds: p.GraceEnds, UpdatesUntil: p.UpdatesUntil}
		if c := p.Clock; c != nil {
			l.Clock = &api.ClockStatus{Mode: string(c.Mode), Since: c.Since, GraceEnds: c.GraceEnds, BehindSeconds: c.BehindSeconds, GraceUsedSeconds: c.GraceUsedSeconds, Tampered: c.Tampered, NoLock: c.NoLock, AckedAt: c.AckedAt, AckedBy: c.AckedBy}
		}
		if t := p.TimeSources; t != nil {
			l.TimeSources = &api.TimeSourcesStatus{State: t.State, Offending: t.Offending}
		}
		return l
	}
}

// clockAcker leaves a request to acknowledge a clock rollback for the root helper that keeps the guard (this service cannot write its state).
func clockAcker(dir string) func(by string) error {
	return func(by string) error { return license.WriteAckRequest(dir, by, time.Now()) }
}

// maintenanceOf is how this host quiesces: through the spool of its root helper. Without a usable spool nothing can be asked, and the
// state is still watched, so that an SBC left quiesced goes on alarming.
// supportClientOf asks for support bundles: nil (404 on its routes) when the host has no spool for the helper.
func supportClientOf(spool, state string) *support.Client {
	if fi, err := os.Stat(spool); err != nil || !fi.IsDir() {
		return nil
	}
	return &support.Client{Spool: spool, State: state, Run: support.DefaultRun}
}

// upgradeStagerOf is the staging of release images for the web upgrade: nil (no routes) when the host has no spool for the helper.
func upgradeStagerOf(spool string) *upgradeweb.Stager {
	if spool == "" {
		return nil
	}
	if fi, err := os.Stat(spool); err != nil || !fi.IsDir() {
		return nil
	}
	return &upgradeweb.Stager{Dir: spool}
}

// leftoversOf asks the maintenance helper about the sessions without a call record; nil on a host that has none.
func leftoversOf(m *api.Maintenance) func() relay.Leftovers {
	if m == nil {
		return nil
	}
	return m.Leftovers
}

func maintenanceOf(spool, record string, log io.Writer) *api.Maintenance {
	if spool == "" {
		return nil
	}
	m := &api.Maintenance{Record: func() (maint.Record, error) { return maint.ReadRecord(record) }}
	client := &applyspool.Client{Dir: spool}
	if err := client.Check(); err != nil {
		_, _ = fmt.Fprintln(log, "osbc-api: the maintenance helper cannot be asked:", err)
		return m
	}
	m.Helper = client
	return m
}

// ocspCertNames names the pinned certificates of the running configuration, "<context>/<file>".
func ocspCertNames(cs *cfgstore.Store) func() []string {
	return func() []string {
		c, ok := cs.Running()
		if !ok {
			return nil
		}
		var out []string
		for _, t := range c.TLSContexts {
			if t.OCSPURL == "" {
				continue
			}
			for _, f := range t.OCSPCertFiles {
				out = append(out, t.Name+"/"+path.Base(f))
			}
		}
		return out
	}
}

// crlContextNames names the TLS contexts of the running configuration that have addresses for revocation lists.
func crlContextNames(cs *cfgstore.Store) func() []string {
	return func() []string {
		c, ok := cs.Running()
		if !ok {
			return nil
		}
		var out []string
		for _, t := range c.TLSContexts {
			if len(t.CRLURLs) > 0 {
				out = append(out, t.Name)
			}
		}
		return out
	}
}

// tlsTrunkNames names the TLS trunks of the running configuration (none while there is no running configuration).
// grafanaBaseOf and grafanaOriginOf give the Grafana of the running configuration's monitoring section (monitoring.grafana_url) at each call: its address as the
// dashboards' links are made from it, and its origin, which the page's Content-Security-Policy lets the page frame. Empty when there is none.
func grafanaBaseOf(running func() (config.Config, bool)) func() string {
	return func() string {
		c, ok := running()
		if !ok {
			return ""
		}
		return c.Monitoring.GrafanaBase()
	}
}

// demoHistoryOf says at each call whether the running configuration asks for the demo history (monitoring.demo_history): never before a configuration is
// committed, never without the section.
func demoHistoryOf(running func() (config.Config, bool)) func() bool {
	return func() bool {
		c, ok := running()
		return ok && c.Monitoring.DemoHistoryOn()
	}
}

func grafanaOriginOf(running func() (config.Config, bool)) func() string {
	return func() string {
		c, ok := running()
		if !ok {
			return ""
		}
		return c.Monitoring.GrafanaOrigin()
	}
}

func tlsTrunkNames(cs *cfgstore.Store) func() []string {
	return func() []string {
		c, ok := cs.Running()
		if !ok {
			return nil
		}
		var out []string
		for _, t := range c.Trunks {
			if t.Transport == "tls" {
				out = append(out, t.Name)
			}
		}
		return out
	}
}

// pushMetrics writes the metrics of the SBC to an InfluxDB channel every c.MetricsEvery until ctx ends. A failure is reported once, when it
// starts, and once when it ends, and is an alarm (alarm.delivery.failing, for "<channel>:metrics") while it lasts.
func pushMetrics(ctx context.Context, eng *alarm.Engine, c alarm.Channel, host string, src *atomic.Pointer[map[string]func(string) []byte], logf func(string, ...any)) {
	t := time.NewTicker(c.MetricsEvery)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m := src.Load()
		if m == nil {
			continue
		}
		f, ok := (*m)[c.MetricsFormat]
		if !ok {
			continue
		}
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := c.Metrics(wctx, f(host))
		cancel()
		switch {
		case err != nil && !failing && ctx.Err() == nil:
			failing = true
			logf("metrics to the channel %s: %v", c.Name, err)
			if rerr := eng.Raise("alarm.delivery.failing", c.Name+":metrics", err.Error()); rerr != nil {
				logf("the alarm for the metrics of the channel %s could not be raised: %v", c.Name, rerr)
			}
		case err == nil && failing:
			failing = false
			logf("metrics to the channel %s are written again", c.Name)
			_ = eng.Clear("alarm.delivery.failing", c.Name+":metrics")
		}
	}
}

// i3Status gives the status of the logging service, and whether the running configuration has i3 logging at all.
func i3Status(cs *cfgstore.Store, path string) func() (i3service.Status, bool, error) {
	return func() (i3service.Status, bool, error) {
		c, ok := cs.Running()
		if !ok || c.I3Logging == nil {
			return i3service.Status{}, false, nil
		}
		st, err := i3service.ReadStatus(path, time.Now())
		return st, true, err
	}
}

// siprecStatus gives the status of the recording client, and whether the running configuration has a siprec section.
func siprecStatus(cs *cfgstore.Store, path string) func() (siprec.ServiceStatus, bool, error) {
	return func() (siprec.ServiceStatus, bool, error) {
		if c, ok := cs.Running(); !ok || c.SIPREC == nil {
			return siprec.ServiceStatus{}, false, nil
		}
		st, err := siprec.ReadStatus(path, time.Now())
		return st, true, err
	}
}

// recorderOf gives the recording client while the running configuration has a siprec section, and nothing otherwise.
func recorderOf(cs *cfgstore.Store, cl api.Recorder) func() api.Recorder {
	return func() api.Recorder {
		if c, ok := cs.Running(); ok && c.SIPREC != nil {
			return cl
		}
		return nil
	}
}

// msrpStatus gives the status of the MSRP relay, and whether the running configuration has one.
func msrpStatus(cs *cfgstore.Store, path string) func() (msrp.Status, bool, error) {
	return func() (msrp.Status, bool, error) {
		c, ok := cs.Running()
		if !ok || c.MSRP == nil {
			return msrp.Status{}, false, nil
		}
		st, err := msrp.ReadStatus(path, time.Now())
		if err == nil {
			st.Lists = configuredLists(c, st.Lists)
		}
		return st, true, err
	}
}

// configuredLists are the lists of the contexts the configuration gives the relay, as the relay tells of them: one it does not speak of is one it does not
// hold, and a name of its own making is not taken (it would be the key of an alarm and the label of a metric).
func configuredLists(c config.Config, said []msrp.ListState) []msrp.ListState {
	names := []string{c.MSRP.TLSContext}
	for _, t := range c.Trunks {
		names = append(names, t.MSRPTLSContext)
	}
	var out []msrp.ListState
	for _, name := range names {
		if !slices.ContainsFunc(c.TLSContexts, func(t config.TLSContext) bool { return t.Name == name && len(t.CRLURLs) > 0 }) ||
			slices.ContainsFunc(out, func(l msrp.ListState) bool { return l.Context == name }) {
			continue
		}
		state := msrp.ListState{Context: name}
		if i := slices.IndexFunc(said, func(l msrp.ListState) bool { return l.Context == name }); i >= 0 {
			state = said[i]
		}
		out = append(out, state)
	}
	return out
}

// haStatus gives the conditions the HA service published, and whether the running configuration has an HA pair at all (a node that is not in one has no such
// alarms, and the status is not read).
func haStatus(cs *cfgstore.Store, path string) func() ([]alarm.Condition, bool, error) {
	return func() ([]alarm.Condition, bool, error) {
		c, ok := cs.Running()
		if !ok || c.HA == nil {
			return nil, false, nil
		}
		conds, err := ha.ReadStatus(path, time.Now())
		return conds, true, err
	}
}

// switchoverOf is how the API asks the HA service of this node to hand the role to its standby: through the control socket the service serves for the management
// service's user. It is nil when the HA user is not set. A host whose running configuration has no pair, and a user that cannot be trusted (root, the unmapped
// user), are refused without the socket being touched.
func switchoverOf(running func() (config.Config, bool), sock, haUser string, uidOf func(string) (int, error), ask func(ctx context.Context, path string, uid int) error) func(context.Context) error {
	if haUser == "" {
		return nil
	}
	return func(ctx context.Context) error {
		if c, ok := running(); !ok || c.HA == nil {
			return &api.SwitchRefused{Reason: "this host is not configured as a node of a pair"}
		}
		uid, err := uidOf(haUser)
		if err != nil || uid <= 0 || uid == 65534 || uid == os.Geteuid() {
			return errors.New("the HA user is not one that can be trusted")
		}
		err = ask(ctx, sock, uid)
		var re *ha.SyncRefused
		if errors.As(err, &re) && !strings.HasPrefix(re.Reason, "timed out") && !strings.HasPrefix(re.Reason, "busy") {
			return &api.SwitchRefused{Reason: re.Reason} // the node's own answer; a time-out or a busy socket may still be carried out, and is not a refusal
		}
		return err
	}
}

// confirmedSwitchoverOf is switchoverOf for a request with the phrase that a person typed.
func confirmedSwitchoverOf(running func() (config.Config, bool), sock, haUser string, uidOf func(string) (int, error), ask func(ctx context.Context, path string, uid int, phrase string) error) func(context.Context, string) error {
	if haUser == "" {
		return nil
	}
	return func(ctx context.Context, phrase string) error {
		return switchoverOf(running, sock, haUser, uidOf, func(ctx context.Context, path string, uid int) error { return ask(ctx, path, uid, phrase) })(ctx)
	}
}

// ownUUIDOf asks the file helper what machine this is (nil: there is no helper to ask).
func ownUUIDOf(h api.FileHelper) func() (string, error) {
	if h == nil {
		return nil
	}
	return func() (string, error) {
		res, err := h.Do(filesweb.Request{Op: filesweb.OpSystemUUID})
		if err != nil {
			return "", err
		}
		if !res.OK {
			return "", errors.New(res.Error)
		}
		return res.UUID, nil
	}
}

// filesClientOf is the client of the file helper: nil (no routes) when the host has no spool for it. The interface is nil, not a nil pointer in an interface.
func filesClientOf(spool string) api.FileHelper {
	if spool == "" {
		return nil
	}
	if fi, err := os.Stat(spool); err != nil || !fi.IsDir() {
		return nil
	}
	return &filesweb.Client{Dir: spool}
}

// upgradeFreeze is the freeze of the configuration as the API asks for it.
type upgradeFreeze struct {
	*freeze.Gate
	running func() (config.Config, bool)
}

func freezeOf(g *freeze.Gate, running func() (config.Config, bool)) upgradeFreeze {
	return upgradeFreeze{g, running}
}

func (f upgradeFreeze) State() freeze.State {
	c, ok := f.running()
	return f.Gate.State(ok && c.HA != nil)
}

// isTrunkOf says whether the running configuration has a trunk of the name.
func isTrunkOf(running func() (config.Config, bool)) func(string) bool {
	return func(name string) bool {
		c, ok := running()
		return ok && slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool { return t.Name == name })
	}
}

// fileInUseBy says whether the running or the candidate configuration names a file: it is not removed then.
func fileInUseBy(cs *cfgstore.Store) func(string) bool {
	return func(path string) bool {
		docs := []any{}
		if c, ok := cs.Running(); ok {
			docs = append(docs, c)
		}
		if c, _, ok := cs.Candidate(); ok {
			docs = append(docs, c)
		}
		return namesPath(path, docs...)
	}
}

// channelsName says whether the channels file names a path: without that file the service would not start again.
func channelsName(file string) func(string) bool {
	return func(path string) bool {
		b, err := os.ReadFile(file) //nolint:gosec // the operator's path, read at the start too
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		var doc any
		if err != nil || json.Unmarshal(b, &doc) != nil {
			return true // what cannot be read is not shown to be unused
		}
		return namesPath(path, doc)
	}
}

// inUseAny says a file is in use when the documents the function gives name it, or any of the other checks says so.
func inUseAny(docs func() []any, others ...func(string) bool) func(string) bool {
	return func(path string) bool {
		if namesPath(path, docs()...) {
			return true
		}
		for _, o := range others {
			if o(path) {
				return true
			}
		}
		return false
	}
}

// namesPath says whether a document holds the path as a whole string value.
func namesPath(path string, docs ...any) bool {
	for _, d := range docs {
		b, err := json.Marshal(d)
		if err != nil {
			return true // what cannot be read is not shown to be unused
		}
		if bytes.Contains(b, []byte(`"`+path+`"`)) {
			return true
		}
	}
	return false
}

// mediaFilterOf is what the alarms of the closed media ports look at.
func mediaFilterOf(running func() (config.Config, bool), path string) func() (bool, mediafw.Status, error) {
	return func() (bool, mediafw.Status, error) {
		c, ok := running()
		if !ok || !render.MediaFilterWanted(c) {
			return false, mediafw.Status{}, nil
		}
		st, err := mediafw.ReadStatus(path)
		return true, st, err
	}
}
