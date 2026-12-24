// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"strings"
	"testing"
)

func TestParseTakesWhatTheTableHas(t *testing.T) {
	for line, want := range map[string]struct {
		name string
		args map[string]string
	}{
		"show status":                                                     {"show status", nil},
		"  show   status  ":                                               {"show status", nil},
		"show logs api":                                                   {"show logs", map[string]string{"service": "api"}},
		"show logs signalling lines 50 follow":                            {"show logs", map[string]string{"service": "signalling", "lines": "50", "follow": "yes"}},
		"show logs ha follow lines 50":                                    {"show logs", map[string]string{"service": "ha", "lines": "50", "follow": "yes"}},
		"show logs ha since 2026-12-23T10:00":                             {"show logs", map[string]string{"service": "ha", "since": "2026-12-23T10:00"}},
		"show logs ha since 10min":                                        {"show logs", map[string]string{"service": "ha", "since": "10min"}},
		"service restart api confirm":                                     {"service restart", map[string]string{"service": "api"}},
		"net ping 192.0.2.1":                                              {"net ping", map[string]string{"host": "192.0.2.1"}},
		"net ping sip.example.net count 3":                                {"net ping", map[string]string{"host": "sip.example.net", "count": "3"}},
		"net ping 2001:db8::1 link eth0.100":                              {"net ping", map[string]string{"host": "2001:db8::1", "link": "eth0.100"}},
		"net scan 192.0.2.0/28 5060-5061,443 udp":                         {"net scan", map[string]string{"target": "192.0.2.0/28", "ports": "443,5060-5061", "udp": "yes"}},
		"net sip-check trunk carrier-a":                                   {"net sip-check trunk", map[string]string{"trunk": "carrier-a"}},
		"net sip-check host 192.0.2.9 port 5070":                          {"net sip-check host", map[string]string{"host": "192.0.2.9", "port": "5070"}},
		"user reset jane-doe confirm":                                     {"user reset", map[string]string{"user": "jane-doe"}},
		"license install usb site-1.lic":                                  {"license install usb", map[string]string{"file": "site-1.lic"}},
		"network set-address eth0 192.0.2.5/24 gateway 192.0.2.1 confirm": {"network set-address", map[string]string{"link": "eth0", "address": "192.0.2.5/24", "gateway": "192.0.2.1"}},
	} {
		c, err := Parse(line)
		if err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		if c.Command.Name != want.name || len(c.Args) != len(want.args) {
			t.Errorf("%q: %s %v", line, c.Command.Name, c.Args)
		}
		for k, v := range want.args {
			if c.Args[k] != v {
				t.Errorf("%q: %s is %q, not %q", line, k, c.Args[k], v)
			}
		}
	}
}

// Every one of these tries to get something the table does not have.
func TestParseRefusesWaysOut(t *testing.T) {
	good := "show logs api"
	if _, err := Parse(good); err != nil {
		t.Fatalf("the test needs %q to work: %v", good, err)
	}
	bad := []string{
		"", " ", "sh", "bash", "/bin/sh", "sudo su", "su -", "!sh", ":!sh", "exec sh", "scp -t /tmp", "scp -f /etc/passwd", "sftp-server", "/usr/libexec/openssh/sftp-server",
		"rsync --server .", "show", "show status extra", "show status;sh", "show status ; sh", "show status | sh", "show status && sh", "show status `sh`", "show status $(sh)",
		"show logs", "show logs sshd.service", "show logs ../../etc", "show logs *", "show logs api;id", "show logs $HOME", "show logs -f", "show logs --no-pager", "show logs api -f",
		"show logs api --output=cat", "show logs api lines", "show logs api lines -5", "show logs api lines 0", "show logs api lines 99999999999999999999", "show logs api lines 5 lines 6",
		"show logs api since", "show logs api since -1h", "show logs api since now;id", "show logs api since 2026-13-45", "show logs api follow follow",
		"show logs api\nsh", "show logs api\r", "show logs api\x00", "show logs \x1b[2Japi", "show\tstatus", "show logs api\x7f", "show l\u00f6gs", "show logs \u202eipa", "\xff\xfe",
		"net ping -f", "net ping -I eth0", "net ping 192.0.2.1 -f", "net ping 192.0.2.1;sh", "net ping 192.0.2.1 count 1000000", "net ping @file", "net ping a..b", "net ping -", "net ping .",
		"net ping fe80::1%eth0", "net ping 192.0.2.1 link -eth0", "net ping 192.0.2.1 link ../x", "net ping 192.0.2.1 link eth0;id",
		"net scan 10.0.0.0/8 80", "net scan 2001:db8::/64 80", "net scan 192.0.2.1 1-65535", "net scan 192.0.2.1 0", "net scan 192.0.2.1 65536", "net scan 192.0.2.1 90-80", "net scan 192.0.2.1 80,",
		"net scan 192.0.2.1 80 --script=x", "net scan -iL /etc/shadow", "net capture eth0 -w /etc/passwd", "net capture eth0 -z sh", "net capture any seconds 999999",
		"license install usb ../../etc/shadow", "license install usb /etc/shadow", "license install usb .hidden", "license install usb a/b", "license install usb -x", "license install usb a\\b",
		"service restart sshd", "service restart kamailio.service", "service restart", "service restart -a", "user reset root;id", "user reset -name", "user reset Root",
		"config rollback -1", "config rollback x", "logdisk use /dev/sda", "logdisk use ../sda", "logdisk use sda;id", "confirm", "show status confirm confirm",
		"network set-address eth0 192.0.2.5 confirm", "network set-address eth0 0.0.0.0/0 confirm", "network set-address eth0 192.0.2.5/24 gateway 192.0.2.5;id",
		strings.Repeat("a", 5000), "show logs " + strings.Repeat("api ", 400), "net ping " + strings.Repeat("a.", 200) + "net",
	}
	for _, line := range bad {
		if c, err := Parse(line); err == nil {
			t.Errorf("%q became %s %v", line, c.Command.Name, c.Args)
		} else if e := err.Error(); strings.ContainsAny(e, "\x00\x1b\n\r\x7f") || strings.Contains(e, "\u202e") || len(e) > 400 {
			t.Errorf("the refusal of %q is not safe to show: %q", line, e)
		}
	}
}

// No argument that passed can be taken for an option by the program it is given to.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"show logs api lines 5", "net ping 192.0.2.1", "net scan 192.0.2.1 80,443", "user reset jane confirm", "license install usb a.lic"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		c, err := Parse(line)
		if err != nil {
			return
		}
		for k, v := range c.Args {
			if v == "" || v[0] == '-' || strings.ContainsAny(v, " \t\n\r\x00;|&$`\\\"'<>(){}*?!~#%=") {
				t.Fatalf("%q: %s = %q", line, k, v)
			}
		}
	})
}
