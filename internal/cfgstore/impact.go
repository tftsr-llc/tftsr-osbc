// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// Impact is what making a change live does to the calls that are up.
type Impact struct {
	// Signalling: Kamailio is restarted, because it reads its script and its tables only when it starts. The calls that are up go on (docs/KEEP-CALLS.md). Those that
	// are being set up are waited for (keepcalls.LongestWait) and then cut; and a caller on TCP or TLS that takes no connection is not told when the other side hangs up.
	Signalling bool
	// Listener: an address or a port the SBC took signalling on is closed. A side of a call that sends there does not reach the SBC any more.
	Listener bool
	// Media: the media relay is restarted, and the audio of the calls that are up ends.
	Media bool
	// Text: the MSRP relay is restarted, and the text sessions of the calls that are up end.
	Text bool
	// Recordings: the recording client is restarted, and the recordings of the calls that are up end.
	Recordings bool
	// Address: the host's links or their addresses change.
	Address bool
	// Role: the HA service takes other settings, and the active role can move to the other node for it.
	Role bool
}

// Any says whether calls that are up notice the change at all.
func (i Impact) Any() bool { return i != Impact{} }

// EndsCalls says whether the change ends calls that are up, or can. The loss of a text session or of a recording alone is not that: the call goes on.
// A restart of the signalling service alone is not that either.
func (i Impact) EndsCalls() bool { return i.Media || i.Listener || i.Address || i.Role }

// Reasons says it in plain words, for a person.
func (i Impact) Reasons() []string {
	var out []string
	for _, x := range []struct {
		on   bool
		text string
	}{
		{i.Signalling, "the signalling service restarts: the calls that are up go on, those that are being set up are waited for (up to 20 seconds, longer for emergency calls) and then cut"},
		{i.Listener, "an address or a port that takes signalling is closed: a call whose peer sends there cannot be ended by that peer"},
		{i.Media, "the media relay restarts: the calls that are up can lose their audio, and nothing ends them"},
		{i.Text, "the MSRP relay restarts: the text sessions of the calls that are up end"},
		{i.Recordings, "the recording client restarts: the recordings of the calls that are up end"},
		{i.Address, "addresses of the host change: calls that use them end"},
		{i.Role, "the active role can move to the other node"},
	} {
		if x.on {
			out = append(out, x.text)
		}
	}
	return out
}

// ImpactOf says what a commit of "to" does to the calls that are up on an SBC that runs "from". It is made with the renderer and the rules of the apply itself, not
// with a list of sections. It is a plan: the host can have other files installed than "from" renders to today (after an upgrade, or with a password
// file that was changed), and then the apply does more. ApplyIdle decides by what is installed.
func ImpactOf(from, to config.Config) (Impact, error) {
	old, err := planFiles(from)
	if err != nil {
		return Impact{}, fmt.Errorf("the running configuration: %w", err)
	}
	files, err := planFiles(to)
	if err != nil {
		return Impact{}, err
	}
	var changed []string
	for n := range files {
		if n != maintFile && old[n] != files[n] {
			changed = append(changed, n)
		}
	}
	for n := range old {
		if _, still := files[n]; !still && n != maintFile && n != relayFile { // a relay on another host leaves our file alone
			changed = append(changed, n)
		}
	}
	sides := sidecars(to)
	i := impactOfChange(servicesChanged(changed, sides, old, files), sides)
	// The copies of the files of a TLS context are made by the applier and cannot be read here: another context, or another file in it, is a change.
	if !i.Text && from.MSRP != nil && to.MSRP != nil && from.MSRP.Secure() {
		i.Text = tlsContext(from, from.MSRP.TLSContext).CertificateFile != tlsContext(to, to.MSRP.TLSContext).CertificateFile ||
			tlsContext(from, from.MSRP.TLSContext).PrivateKeyFile != tlsContext(to, to.MSRP.TLSContext).PrivateKeyFile
	}
	if !i.Recordings && from.SIPREC != nil && to.SIPREC != nil && from.SIPREC.TLSContext != "" {
		a, b := tlsContext(from, from.SIPREC.TLSContext), tlsContext(to, to.SIPREC.TLSContext)
		i.Recordings = a.CAFile != b.CAFile || a.CertificateFile != b.CertificateFile || a.PrivateKeyFile != b.PrivateKeyFile
	}
	x := addressImpact(from, to)
	i.Address, i.Role = x.Address, x.Role
	i.Listener = listenerGone(from.Listen, to.Listen)
	return i, nil
}

// maintFile and relayFile are the generated names of the files that an apply treats in a way of its own.
const (
	maintFile = "maint.dbtext"
	relayFile = "rtpengine.conf"
	// firewallFile is loaded without a restart of any service, and the rules keep the connections that are up.
	firewallFile = "osbc.nft"
)

// planFiles renders a configuration to compare it with another one. The license and what only the host knows are the same for both, so they are made up: the
// files are never installed.
func planFiles(c config.Config) (render.Files, error) {
	ent := license.Free()
	for _, f := range []license.Feature{license.FeatureNENA, license.FeatureTLS, license.FeatureHA, license.FeatureTranscoding, license.FeatureSIPREC, license.FeatureLoST, license.FeatureClustering, license.FeatureWebRTC} {
		if !ent.Has(f) {
			ent.Features = append(slices.Clone(ent.Features), f)
		}
	}
	rt := render.Runtime{SessionPassword: strings.Repeat("0", 64), CaptureKeys: map[string]string{}}
	if c.Capture != nil {
		for _, f := range c.Capture.Feeds {
			if f.AuthKeyFile != "" {
				rt.CaptureKeys[f.AuthKeyFile] = "plan"
			}
		}
	}
	return render.KamailioWith(c, ent, rt)
}

// addressImpact is the part of the impact that is not in the files of the services.
func addressImpact(from, to config.Config) Impact {
	return Impact{Address: netRenderDigest(from) != netRenderDigest(to), Role: !bytes.Equal(haRuntime(from), haRuntime(to))}
}

// listenerGone says whether something the SBC listened on is not there any more.
func listenerGone(from, to config.Listen) bool {
	now := to.All()
	for _, a := range from.All() {
		if !slices.Contains(now, a) {
			return true
		}
	}
	gone := func(was, is int) bool { return was != 0 && was != is }
	return gone(from.UDPPort, to.UDPPort) || gone(from.TCPPort, to.TCPPort) || gone(from.TLSPort, to.TLSPort)
}

// haRuntime is what the HA service reads, nil with no pair. A section it cannot be made from is not equal to any other.
func haRuntime(c config.Config) []byte {
	if c.HA == nil {
		return nil
	}
	rt, err := ha.RuntimeFrom(c)
	if err != nil {
		return []byte(err.Error())
	}
	b, err := rt.Marshal()
	if err != nil {
		return []byte(err.Error())
	}
	return b
}

// sidecars are the services with files of their own, in the order LoST, MSRP, i3 logging, recording. Their files are not the signalling service's or the relay's: a
// change of them alone drops no call.
func sidecars(c config.Config) []*sidecar {
	same := func(d string) string { return d }
	return []*sidecar{
		{what: "the LoST sidecar", unit: "osbc-lost-setup.service", doc: render.LoSTConfigFile, files: lostFiles, settings: lostSettings, wanted: c.LoST != nil},
		{what: "the MSRP relay", unit: "osbc-msrp-setup.service", doc: render.MSRPConfigFile, files: msrpFiles, settings: same, wanted: c.MSRP != nil},
		{what: "the logging service", unit: "osbc-i3log-setup.service", doc: render.I3ConfigFile, files: i3Files, settings: i3Settings, wanted: c.I3Logging != nil},
		{what: "the recording service", unit: "osbc-siprec-setup.service", doc: render.SIPRECConfigFile, files: siprecFiles, settings: same, wanted: c.SIPREC != nil},
	}
}

// ownFiles are files that no service of the calls reads: journald's retention, the SNMPv3 agent's, which is set up when everything else succeeded, the limits of
// the call detail records, which their service reads again by itself, and the host names of the media filter, whose rules name a set for each and change with them.
var ownFiles = []string{journalFile, render.SNMPConfigFile, render.CDRConfigFile, mediafw.ConfigFile}

// servicesChanged takes the files that concern no call, and those of the sidecars, out of the changed ones, and notes at each sidecar whether what it reads changed.
// What is left is the firewall's, the relay's and the signalling service's.
func servicesChanged(changed []string, sides []*sidecar, old, files render.Files) []string {
	changed = slices.DeleteFunc(slices.Clone(changed), func(f string) bool { return slices.Contains(ownFiles, f) })
	for _, s := range sides {
		changed = s.take(changed, old, files)
	}
	return changed
}

// impactOfChange is what an apply does with what servicesChanged left.
func impactOfChange(changed []string, sides []*sidecar) Impact {
	var i Impact
	for _, f := range changed {
		i.Signalling = i.Signalling || f != firewallFile
		i.Media = i.Media || f == relayFile
	}
	for _, s := range sides {
		if s.had && s.changed { // one that is new has nothing to lose
			i.Text = i.Text || s.doc == render.MSRPConfigFile
			i.Recordings = i.Recordings || s.doc == render.SIPRECConfigFile
		}
	}
	return i
}

// CallsUpError says that a change waits because calls are up. A change that nobody at the SBC looks at waits for a restart of the signalling service too: it keeps
// the calls that are up, but not every caller on TCP or TLS can be reached after it. Calls is their number, or -1 when it is not known.
type CallsUpError struct {
	Calls int
	Err   error // why the number is not known
}

func (e *CallsUpError) Error() string {
	if e.Calls < 0 {
		return fmt.Sprintf("it is not known whether calls are up, and the change could harm them: %v", e.Err)
	}
	return fmt.Sprintf("%d calls are up, and the change could harm them", e.Calls)
}

func (e *CallsUpError) Unwrap() error { return e.Err }

// noCalls is nil when no call is up.
func (a *SystemApplier) noCalls() error {
	if a.CallsUp == nil {
		return &CallsUpError{Calls: -1, Err: errors.New("this host cannot count them")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	n, err := a.CallsUp(ctx)
	if err != nil {
		return &CallsUpError{Calls: -1, Err: err}
	}
	if n != 0 {
		return &CallsUpError{Calls: n}
	}
	return nil
}

// networkIdle refuses a change of the host's network under calls that are up.
func (a *SystemApplier) networkIdle(c config.Config) error {
	n, ok := a.Network.(interface {
		WouldChange(links []config.Interface) (bool, error)
	})
	if ok {
		would, err := n.WouldChange(c.NetworkLinks())
		if err != nil {
			return err
		}
		if !would {
			return nil
		}
	}
	return a.noCalls()
}
