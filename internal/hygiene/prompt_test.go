// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// The spoken message a dispatcher hears before a call with no audio path ends (docs/design/transcoding.md section 7): a synthetic
// voice whose licence lets us ship it, in a form the relay plays into G.711, with its origin written next to it.
func TestTheNoAudioPromptIsPlayableAndItsOriginIsRecorded(t *testing.T) {
	wav := []byte(read(t, "packaging/prompts/no-audio.wav"))
	if len(wav) < 44 || string(wav[:4]) != "RIFF" || string(wav[8:12]) != "WAVE" {
		t.Fatal("not a WAV file")
	}
	le := binary.LittleEndian
	var format, channels, bits uint16
	var rate uint32
	var data []byte
	for b := wav[12:]; len(b) >= 8; {
		id, n := string(b[:4]), int(le.Uint32(b[4:8]))
		if n < 0 || n > len(b)-8 {
			t.Fatalf("chunk %q is longer than the file", id)
		}
		switch body := b[8 : 8+n]; {
		case id == "fmt " && n >= 16:
			format, channels, rate, bits = le.Uint16(body), le.Uint16(body[2:]), le.Uint32(body[4:]), le.Uint16(body[14:])
		case id == "data":
			data = body
		}
		b = b[min(len(b), 8+n+n%2):]
	}
	if format != 1 || channels != 1 || rate != 8000 || bits != 16 {
		t.Fatalf("want 16-bit PCM, mono, 8000 Hz; got format %d, %d channels, %d Hz, %d bits", format, channels, rate, bits)
	}
	if secs := float64(len(data)) / 16000; secs < 3 || secs > 8 {
		t.Errorf("the message is %.1f s long", secs)
	}
	peak := 0
	for i := 0; i+1 < len(data); i += 2 {
		v := int(int16(le.Uint16(data[i:]))) //nolint:gosec // a signed sample
		peak = max(peak, v, -v)
	}
	if peak < 8000 || peak >= 32767 {
		t.Errorf("peak sample %d: too quiet to hear, or clipped", peak)
	}
	doc := read(t, "packaging/prompts/README.md")
	sum := sha256.Sum256(wav)
	for _, must := range []string{
		"\"This call has no audio and will be disconnected. Call back the caller now.\"",
		"flite 2.2", "slt", "LICENSE.flite", hex.EncodeToString(sum[:]),
	} {
		if !strings.Contains(doc, must) {
			t.Errorf("packaging/prompts/README.md lacks %q", must)
		}
	}
	if !strings.Contains(read(t, "packaging/prompts/LICENSE.flite"), "Carnegie Mellon University") {
		t.Error("packaging/prompts/LICENSE.flite is not the licence of the voice")
	}
	if !strings.Contains(read(t, "THIRD_PARTY_LICENSES.md"), "packaging/prompts/no-audio.wav") {
		t.Error("THIRD_PARTY_LICENSES.md does not list the recorded message")
	}
}
