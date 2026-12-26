// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
)

// Boot behaviour of a node (found on the lab pair, 2026-12-21: after a guest reboot, and after a node that the fence power-cycled, the HA service, the signalling
// service and the media relay were not running). The image enables the units a node needs by itself; the HA service, the signalling service and the media relay
// are the applier's to enable, once the node has a configuration, and a node with none starts none of them.

// A unit with no [Install] section is "static": `systemctl enable` succeeds and links nothing, so the HA service never started at boot.
func TestTheHAUnitCanBeEnabledAndOrdersAfterTheAddresses(t *testing.T) {
	text := readFile(t, "../sbc/osbc-ha.service")
	if !regexp.MustCompile(`(?m)^\[Install\]\s*\nWantedBy=multi-user\.target\s*$`).MatchString(text) {
		t.Error("osbc-ha.service has no [Install] section with WantedBy=multi-user.target: enabling it links nothing")
	}
	u := unitLines(text)
	for _, want := range []string{
		"After=network-online.target osbc-hostnet-boot.service osbc-firewall.service",
		"ConditionPathExists=/etc/osbc-ha-runtime/runtime.json",
		"Restart=on-failure",
		"RestartSec=200ms",          // the peer powers a node off that is not back within the dead time (internal/ha/crash_test.go)
		"StartLimitIntervalSec=0",   // with the short wait a few crashes would reach the default limit, and the node would have no HA service for good
		"RestartForceExitStatus=75", // cmd/osbc-ha exitSettings: a service that ended to take new settings comes back
		"SuccessExitStatus=75",
		"KillMode=mixed", // a stop signals the service alone: the ip command that takes the addresses off must not be ended with it
		"NoNewPrivileges=yes",
		"User=osbc-ha",
		"LimitCORE=0", // the password of the BMC is in the environment of ipmitool while it runs: a core file would hold it
	} {
		if !u[want] {
			t.Errorf("osbc-ha.service lost %q", want)
		}
	}
}

// The image build enables its units by name. The HA service, the session database, the signalling service and the media relay are not in that list: an [Install]
// section does not turn a unit on, the image's enable line and the presets do.
func TestTheImageDoesNotEnableTheUnitsOfAPairOrOfAConfiguredNode(t *testing.T) {
	cf := imageText(t)
	enables := regexp.MustCompile(`systemctl enable ([^;&|\n]*)`).FindAllStringSubmatch(strings.ReplaceAll(cf, "\\\n", " "), -1)
	if len(enables) == 0 {
		t.Fatal("no enable line in the image: the test is looking in the wrong place")
	}
	for _, m := range enables {
		for _, unit := range strings.Fields(m[1]) {
			for _, bad := range []string{"osbc-ha.service", "osbc-ha-password", "valkey", "kamailio", "rtpengine"} {
				if strings.HasPrefix(unit, bad) {
					t.Errorf("the image enables %s", unit)
				}
			}
		}
	}
	// no preset file turns them on either
	for _, p := range []string{"../sbc", "../appliance"} {
		ents, err := os.ReadDir(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".preset") {
				for _, l := range strings.Split(readFile(t, p+"/"+e.Name()), "\n") {
					if strings.HasPrefix(l, "enable ") && (strings.Contains(l, "osbc-ha") || strings.Contains(l, "kamailio") || strings.Contains(l, "rtpengine")) {
						t.Errorf("%s/%s: %s", p, e.Name(), l)
					}
				}
			}
		}
	}
}

// Kamailio and the media relay are enabled by the applier (internal/cfgstore: TestAnAppliedConfigurationEnablesTheServicesForTheNextBoot), so at boot they come
// after the host's network, the firewall and, on a pair, the session database. The addresses of a pair (the virtual ones) may not exist yet when they bind: the
// image has ip_nonlocal_bind, so the bind succeeds before osbc-ha holds them.
func TestTheServicesOfAConfiguredNodeStartAfterTheNetworkAndTheFirewall(t *testing.T) {
	for _, f := range []string{"../sbc/osbc-boot-kamailio.conf", "../sbc/osbc-boot-rtpengine.conf"} {
		u := unitLines(readFile(t, f))
		if !u["[Unit]"] {
			t.Errorf("%s has no [Unit] section", f)
		}
		found := false
		for l := range u {
			if strings.HasPrefix(l, "After=") && strings.Contains(l, "osbc-hostnet-boot.service") && strings.Contains(l, "osbc-firewall.service") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s does not order the unit after osbc-hostnet-boot.service and osbc-firewall.service", f)
		}
		for l := range u {
			if strings.HasPrefix(l, "Requires=") || strings.HasPrefix(l, "BindsTo=") || strings.HasPrefix(l, "ConditionPathExists=!") {
				t.Errorf("%s: %s would tie the unit to something else", f, l)
			}
		}
	}
	if !strings.Contains(readFile(t, "../sbc/osbc-boot-rtpengine.conf"), " valkey.service\n") {
		t.Error("the relay must come after the session database of a pair (an ordering only: it does not start it)")
	}
	if !regexp.MustCompile(`net\.ipv4\.ip_nonlocal_bind\s*=\s*1`).MatchString(readFile(t, "../sbc/sysctl-osbc.conf")) {
		t.Error("ip_nonlocal_bind is off: a service that starts before osbc-ha holds the virtual addresses could not bind them")
	}
	cf := imageText(t)
	for _, want := range []string{"osbc-boot-kamailio.conf /usr/lib/systemd/system/kamailio.service.d/", "osbc-boot-rtpengine.conf /usr/lib/systemd/system/rtpengine.service.d/"} {
		if !strings.Contains(cf, want) {
			t.Errorf("the image does not install %s", want)
		}
	}
}

// systemd gives a unit up for good after five starts in ten seconds unless it is told otherwise: a media relay or a signalling service that a few bad messages
// ended in a row would then stay down until someone came. Both are always started again, with a pause between two starts so that a service that cannot start does
// not fill the host. (A pause that grows needs systemd 254; the image has 252.)
func TestTheServicesThatCarryCallsAreAlwaysStartedAgain(t *testing.T) {
	for f, pause := range map[string]string{"../sbc/osbc-boot-kamailio.conf": "RestartSec=1s", "../sbc/osbc-boot-rtpengine.conf": "RestartSec=2s"} {
		text := readFile(t, f)
		u := unitLines(text)
		for _, want := range []string{"StartLimitIntervalSec=0", pause, "Restart=on-failure"} {
			if !u[want] {
				t.Errorf("%s lacks %q", f, want)
			}
		}
		if limit, service := strings.Index(text, "\nStartLimitIntervalSec="), strings.Index(text, "\n[Service]"); limit < 0 || limit > service {
			t.Errorf("%s: StartLimitIntervalSec belongs in [Unit]; systemd ignores it in [Service]", f)
		}
	}
}

// The statement of the boot behaviour in the operations guide is the one the units and the applier make true.
func TestTheOperationsGuideStatesTheBootBehaviour(t *testing.T) {
	doc := readFile(t, "../../docs/OPERATIONS.md")
	for _, want := range []string{
		"## Boot behaviour",
		"enables `kamailio`",
		"`osbc-ha`",
		"standby",
		"never takes the active role",
		"no configuration",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/OPERATIONS.md does not say %q", want)
		}
	}
}

// At boot the services of a node do not start when the firewall failed to load: After= orders them but does not depend on it, and a node must not carry
// signalling, media or the virtual addresses with no rules. A firewall that was skipped (no rules file) is not a failed one, and Requires= is not used: the
// applier stops the firewall unit to remove the rules, which would stop the services with it.
func TestTheServicesDoNotStartAtBootWhenTheFirewallFailed(t *testing.T) {
	const guard = "ExecCondition=+/bin/sh -c '! /usr/bin/systemctl -q is-failed osbc-firewall.service'"
	for _, f := range []string{"../sbc/osbc-boot-kamailio.conf", "../sbc/osbc-boot-rtpengine.conf", "../sbc/osbc-ha.service"} {
		if !unitLines(readFile(t, f))[guard] {
			t.Errorf("%s does not hold the firewall guard", f)
		}
	}
}

// imageText is the image of the product as build steps, the package it installs included.
func imageText(t *testing.T) string {
	t.Helper()
	s, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	return s
}
