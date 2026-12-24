// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// The configuration the relay is installed with, in the image, is the one in the repository: the RPM is built from it, and an RPM built before a change of that file
// would put the old range into every image (until the first configuration is applied and the file rewritten). `make rtpengine-rpm` rebuilds the RPM when the file changed.
func TestTheImagesRelayConfigurationIsThePackagedOne(t *testing.T) {
	want, err := os.ReadFile("../../packaging/rtpengine/rtpengine.conf")
	if err != nil {
		t.Fatal(err)
	}
	got, err := run(60*time.Second, "", nil, "docker", "run", "--rm", "--platform", "linux/amd64", testimage.SBC(), "cat", "/etc/rtpengine/rtpengine.conf")
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if got != string(want) {
		t.Errorf("the relay's configuration in the image is not the packaged one (the RPM was built before the file changed): make rtpengine-rpm rebuilds it")
	}
}

// The kernel does not hand the relay's ports out as ephemeral ports, on a host tuned to a wider range too.
func TestTheImageReservesTheRelaysPortsFromTheKernel(t *testing.T) {
	got, err := run(60*time.Second, "", nil, "docker", "run", "--rm", "--platform", "linux/amd64", testimage.SBC(), "cat", "/usr/lib/sysctl.d/50-osbc.conf")
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	want := "net.ipv4.ip_local_reserved_ports = 16384-65535\nnet.ipv4.ip_local_port_range = 10000 16383\n"
	if !strings.Contains(got, want) {
		t.Errorf("the sysctl file of the image:\n%s", got)
	}
}
