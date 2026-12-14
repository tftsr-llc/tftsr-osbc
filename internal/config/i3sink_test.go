// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func i3AndFeed(mut func(*CaptureFeed)) Config {
	c := i3Config()
	f := CaptureFeed{Name: "ops", Type: CaptureTypeHEP, Address: "capture.example.com:9060", TLSContext: "carrier-ca", SIP: true}
	mut(&f)
	c.Capture = &Capture{Feeds: []CaptureFeed{f}}
	return c
}

// The signalling service has one setting for the HEP version of everything it sends, and the logging service reads version 3.
func TestI3LoggingWithAHEPVersion2FeedIsRefused(t *testing.T) {
	if err := i3AndFeed(func(*CaptureFeed) {}).Validate(); err != nil {
		t.Fatalf("a version 3 feed beside i3 logging: %v", err)
	}
	err := i3AndFeed(func(f *CaptureFeed) {
		f.HEPVersion, f.Transport, f.TLSContext, f.Address, f.InsecurePlaintext = 2, CaptureUDP, "", "192.0.2.9:9060", true
	}).Validate()
	if err == nil || !strings.Contains(err.Error(), "hep_version") {
		t.Errorf("a version 2 feed beside i3 logging: %v", err)
	}
}

// A feed files its copies under the caller's Call-ID: one aimed at the logging service's port would let a caller write the mark of any emergency call.
func TestACaptureFeedAimedAtTheLoggingServiceIsRefused(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8097", "127.1.2.3:8097", "localhost:8097", "[::1]:8097", "sbc.example.com:8097"} {
		err := i3AndFeed(func(f *CaptureFeed) {
			f.Transport, f.TLSContext, f.Address, f.InsecurePlaintext, f.AllowLocal = CaptureUDP, "", addr, true, true
		}).Validate()
		if err == nil || !strings.Contains(err.Error(), "i3_logging") {
			t.Errorf("a feed to %s: %v", addr, err)
		}
	}
}

// The sending module puts the password of a feed in every copy it sends, so the logging service's copies carry it too, over loopback only (docs/I3-LOGGING.md).
// The combination stays accepted: a site with both features uses it.
func TestAFeedWithAPasswordBesideI3LoggingIsAccepted(t *testing.T) {
	if err := i3AndFeed(func(f *CaptureFeed) { f.AuthKeyFile = "/etc/osbc-capture/ops.secret" }).Validate(); err != nil {
		t.Errorf("a feed with a password beside i3 logging: %v", err)
	}
}
