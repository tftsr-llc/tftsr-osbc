// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Transcoding in the media relay (docs/design/transcoding.md): rtpengine is built with it, against spandsp, bcg729 and opus from the RPM
// snapshot and against OSBC's own audio-only FFmpeg, built from a source tarball that is its own pinned input (packaging/ffmpeg-src.*).

const ffmpegKeyFingerprint = "FCF986EA15E6E293A5644F10B4322F04D67658D8"

func TestTheFFmpegSourceImageIsPinnedAndMatchesItsLock(t *testing.T) {
	l := keyValues(t, "packaging/ffmpeg-src.lock")
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?$`).MatchString(l["version"]) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(l["sha256"]) || l["signed_by"] != ffmpegKeyFingerprint {
		t.Fatalf("packaging/ffmpeg-src.lock is incomplete or names another signer: %v", l)
	}
	p := readPin(t, "packaging/ffmpeg-src.digest", "src_lock")
	if want := hex12(read(t, "packaging/ffmpeg-src.lock")); p.lock != want {
		t.Errorf("packaging/ffmpeg-src.digest says the lock is %s but it is %s: build and push the source image and update the file", p.lock, want)
	}
	ref := p.image + "@" + checkPinValue(t, "packaging/ffmpeg-src.digest", p)
	cf := read(t, "packaging/rtpengine/Containerfile")
	for _, must := range []string{"ARG FFMPEG_SRC_IMAGE=" + ref, "ARG FFMPEG_VERSION=" + l["version"], "ARG FFMPEG_SHA256=" + l["sha256"]} {
		if !strings.Contains(cf, "\n"+must+"\n") {
			t.Errorf("packaging/rtpengine/Containerfile lacks %q", must)
		}
	}
	for _, must := range []string{"FROM ${FFMPEG_SRC_IMAGE} AS ffmpeg-src", "from=ffmpeg-src", "sha256sum -c"} {
		if !strings.Contains(cf, must) {
			t.Errorf("packaging/rtpengine/Containerfile lacks %q", must)
		}
	}
	if !regexp.MustCompile(`(?m)^FFMPEG_SRC_IMAGE := ` + regexp.QuoteMeta(ref) + `$`).MatchString(read(t, "Makefile")) {
		t.Errorf("the Makefile does not set FFMPEG_SRC_IMAGE := %s", ref)
	}
	if spec := read(t, "packaging/rtpengine/osbc-ffmpeg.spec"); !strings.Contains(spec, "Version:        "+l["version"]+"\n") {
		t.Errorf("packaging/rtpengine/osbc-ffmpeg.spec is not of version %s", l["version"])
	}
}

// The key the tarball's signature is checked with is committed, and pinned by fingerprint and by the sha256 of the file (a change of the
// key file needs a change of this test).
func TestTheFFmpegSigningKeyIsPinned(t *testing.T) {
	k := read(t, "packaging/ffmpeg-key/ffmpeg-devel.asc")
	sum := sha256.Sum256([]byte(k))
	if got := hex.EncodeToString(sum[:]); got != "397b3becedcd5a98769967ff1ff8501ddc89f8368b8f766e4701377d7dbaabe5" {
		t.Errorf("packaging/ffmpeg-key/ffmpeg-devel.asc is not the pinned file (sha256 %s)", got)
	}
	if got := openpgpFingerprint(t, k); got != ffmpegKeyFingerprint {
		t.Errorf("fingerprint of the FFmpeg key = %s", got)
	}
}

func TestRTPEngineIsBuiltWithTranscoding(t *testing.T) {
	spec := read(t, "packaging/rtpengine/rtpengine.spec")
	if strings.Contains(spec, "with_transcoding=no") || !strings.Contains(spec, "with_transcoding=yes") {
		t.Error("rtpengine.spec does not build with transcoding")
	}
	for _, dep := range []string{"spandsp-devel", "bcg729-devel", "osbc-ffmpeg-devel"} {
		if !regexp.MustCompile(`(?m)^BuildRequires:.*\b` + regexp.QuoteMeta(dep) + `\b`).MatchString(spec) {
			t.Errorf("rtpengine.spec does not require %s to build", dep)
		}
	}
	sets := parseList(t)
	for set, names := range map[string][]string{"rtpengine-build": {"spandsp-devel", "bcg729-devel"}, "sbc": {"spandsp", "bcg729", "opus"}} {
		have := " " + strings.Join(sets[set], " ") + " "
		for _, n := range names {
			if !strings.Contains(have, " "+n+" ") {
				t.Errorf("packaging/rpms.list: the set %s lacks %s", set, n)
			}
		}
	}
	// only OSBC's FFmpeg goes in: none of the distribution's
	for set, names := range sets {
		for _, n := range names {
			if strings.HasPrefix(n, "ffmpeg") || strings.HasPrefix(n, "libav") {
				t.Errorf("packaging/rpms.list: the set %s installs %s", set, n)
			}
		}
	}
	sbc := read(t, "packaging/sbc/Containerfile")
	if !strings.Contains(sbc, "packaging/rtpengine/out/osbc-ffmpeg-libs-*.rpm") {
		t.Error("the SBC image does not install osbc-ffmpeg-libs")
	}
	cur := read(t, "packaging/rtpengine/rpm-current.sh")
	for _, f := range []string{"osbc-ffmpeg.spec", "Containerfile", "codecs-check.sh"} {
		if !strings.Contains(cur, f) {
			t.Errorf("rpm-current.sh does not rebuild when %s changes", f)
		}
	}
}

// OSBC's FFmpeg holds only what the relay needs: everything is switched off, then these are switched on.
func TestOSBCsFFmpegIsAudioOnly(t *testing.T) {
	spec := read(t, "packaging/rtpengine/osbc-ffmpeg.spec")
	for _, must := range []string{"--disable-everything", "--disable-autodetect", "--disable-network", "--disable-programs", "--enable-libopus"} {
		if !strings.Contains(spec, must) {
			t.Errorf("osbc-ffmpeg.spec lacks %s", must)
		}
	}
	const codecs = "adpcm_g722,comfortnoise,libopus,pcm_alaw,pcm_mulaw,pcm_s16le"
	want := map[string]string{"--enable-encoder=": codecs, "--enable-decoder=": codecs, "--enable-demuxer=": "wav", "--enable-protocol=": "file"}
	for flag, list := range want {
		m := regexp.MustCompile(regexp.QuoteMeta(flag)+`(\S+)`).FindAllStringSubmatch(spec, -1)
		if len(m) != 1 {
			t.Errorf("osbc-ffmpeg.spec has %d %s flags, want one", len(m), flag)
			continue
		}
		got := strings.Split(m[0][1], ",")
		sort.Strings(got)
		if strings.Join(got, ",") != list {
			t.Errorf("osbc-ffmpeg.spec %s%s, want %s", flag, m[0][1], list)
		}
	}
	for _, bad := range []string{"--enable-gpl", "--enable-nonfree", "--enable-version3", "--enable-muxer", "--enable-parser", "--enable-filter", "--enable-bsf"} {
		if strings.Contains(spec, bad) {
			t.Errorf("osbc-ffmpeg.spec has %s", bad)
		}
	}
}

// The RPM build fails unless the relay reports exactly the codecs OSBC offers: nothing missing, and no AMR or EVS.
func TestTheRTPEngineBuildChecksItsCodecs(t *testing.T) {
	cf := read(t, "packaging/rtpengine/Containerfile")
	if !strings.Contains(cf, "--codecs | sh /tmp/codecs-check.sh") {
		t.Error("packaging/rtpengine/Containerfile does not check the codecs of the relay it built")
	}
	supported := []string{"PCMU", "PCMA", "G722", "opus", "G729", "G729a", "telephone-event", "CN", "red", "X-L16"}
	output := func(names []string, extra string) string {
		s := ""
		for _, n := range names {
			s += "                " + n + ": fully supported (audio)\n"
		}
		return s + "                 AMR: not supported\n                 EVS: not supported\n" + extra
	}
	run := func(in string) (string, error) {
		cmd := exec.CommandContext(context.Background(), "sh", filepath.Join(root, "packaging", "rtpengine", "codecs-check.sh")) //nolint:gosec // the repository's script
		cmd.Stdin = strings.NewReader(in)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if _, err := os.Stat(filepath.Join(root, "packaging", "rtpengine", "codecs-check.sh")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(output(supported, "")); err != nil {
		t.Errorf("the expected codecs are refused: %v %s", err, out)
	}
	for name, in := range map[string]string{
		"a codec is missing":  output(supported[1:], ""),
		"AMR is supported":    output(supported, "                 AMR: fully supported (audio)\n"),
		"EVS only decodes":    output(supported, "                 EVS: supported for decoding only (audio)\n"),
		"no output at all":    "",
		"one only half there": output(supported[1:], "                PCMU: supported for decoding only (audio)\n"),
	} {
		if out, err := run(in); err == nil {
			t.Errorf("%s: accepted: %s", name, out)
		}
	}
}

// ffmpeg-src takes a tarball only if it is the pinned one, with a signature of the pinned key: anything else writes no lock and no image.
func TestTheFFmpegSourceStepRefusesATarballThatIsNotThePinnedOne(t *testing.T) {
	bin := t.TempDir()
	// a curl that serves rubbish for every file it is asked for
	fake := "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && { echo rubbish > \"$2\"; shift; }; shift; done\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fake), 0o700); err != nil { //nolint:gosec // a test program
		t.Fatal(err)
	}
	before := read(t, "packaging/ffmpeg-src.lock")
	out := t.TempDir()
	msg, err := runScript(t, root, []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}, "scripts/build-input-images.sh", "ffmpeg-src", filepath.Join(out, "layout"))
	if err == nil || !strings.Contains(msg, "not the pinned tarball") {
		t.Errorf("a wrong tarball: %v\n%s", err, msg)
	}
	if read(t, "packaging/ffmpeg-src.lock") != before {
		t.Error("the lock was rewritten")
	}
	if _, err := os.Stat(filepath.Join(out, "layout")); err == nil {
		t.Error("an image was made")
	}
}

// A matching sha256 only says the image holds the locked tarball; that the tarball is the FFmpeg project's is its signature, which CI
// checks itself on every pull request: the job `inputs` runs the image script's --verify on the pinned digest.
func TestCIChecksTheSignatureOfTheFFmpegSource(t *testing.T) {
	ci := read(t, ".gitea/workflows/ci.yml")
	start, end := strings.Index(ci, "\n  inputs:\n"), strings.Index(ci, "\n  integration:\n")
	if start < 0 || end < start {
		t.Fatal(".gitea/workflows/ci.yml: no inputs job before the integration job")
	}
	job := ci[start:end]
	for _, must := range []string{
		"sh scripts/build-input-images.sh ffmpeg-src --verify \"$(sed -n 's/^digest=//p' packaging/ffmpeg-src.digest)\"",
		"command -v gpgv",
	} {
		if !strings.Contains(job, must) {
			t.Errorf("the inputs job lacks %q", must)
		}
	}
}
