// SPDX-License-Identifier: AGPL-3.0-only

package sshkey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func blob(parts ...[]byte) string {
	var b bytes.Buffer
	for _, p := range parts {
		put(&b, p)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func ed(t *testing.T) []byte {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func rsaLine(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	put(&b, []byte("ssh-rsa"))
	putInt(&b, big.NewInt(int64(k.E)))
	putInt(&b, k.N)
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestParse(t *testing.T) {
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt := p256.PublicKey().Bytes()
	edKey := "ssh-ed25519 " + blob([]byte("ssh-ed25519"), ed(t))
	for name, line := range map[string]string{
		"ed25519":  edKey,
		"comment":  edKey + " jane@desk",
		"newline":  edKey + "\r\n",
		"rsa":      rsaLine(t, 3072),
		"ecdsa":    "ecdsa-sha2-nistp256 " + blob([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), pt),
		"sk-ed":    "sk-ssh-ed25519@openssh.com " + blob([]byte("sk-ssh-ed25519@openssh.com"), ed(t), []byte("ssh:")),
		"sk-ecdsa": "sk-ecdsa-sha2-nistp256@openssh.com " + blob([]byte("sk-ecdsa-sha2-nistp256@openssh.com"), []byte("nistp256"), pt, []byte("ssh:")),
	} {
		k, err := Parse(line)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if f := strings.Fields(line); k.Line() != f[0]+" "+f[1] || !ValidFingerprint(k.Fingerprint()) {
			t.Errorf("%s became %s (%s)", name, k.Line(), k.Fingerprint())
		}
	}
	off := bytes.Clone(pt)
	off[40] ^= 1
	bad := map[string]struct {
		line string
		err  error
	}{
		"empty":         {"", ErrForm},
		"private":       {"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----", ErrPrivate},
		"putty":         {"PuTTY-User-Key-File-3: ssh-ed25519", ErrPrivate},
		"command":       {`command="/bin/sh" ` + edKey, ErrOptions},
		"environment":   {`environment="LD_PRELOAD=/tmp/x" ` + edKey, ErrOptions},
		"pty":           {"no-pty " + edKey, ErrOptions},
		"two lines":     {edKey + "\n" + edKey, ErrForm},
		"hidden line":   {edKey + " x\ncommand=\"sh\" " + edKey, ErrForm},
		"NUL":           {edKey + " a\x00b", ErrForm},
		"dsa":           {"ssh-dss AAAAB3NzaC1kc3MAAACBAA==", ErrType},
		"certificate":   {"ssh-ed25519-cert-v01@openssh.com AAAA", ErrType},
		"weak rsa":      {rsaLine(t, 2048), ErrWeak},
		"other type":    {"ssh-ed25519 " + blob([]byte("ssh-rsa"), ed(t)), ErrForm},
		"short":         {"ssh-ed25519 " + blob([]byte("ssh-ed25519"), ed(t)[:31]), ErrForm},
		"trailing":      {"ssh-ed25519 " + blob([]byte("ssh-ed25519"), ed(t), []byte("x")), ErrForm},
		"length":        {"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte{255, 255, 255, 255, 1}), ErrForm},
		"off the curve": {"ecdsa-sha2-nistp256 " + blob([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), off), ErrForm},
		"other curve":   {"ecdsa-sha2-nistp256 " + blob([]byte("ecdsa-sha2-nistp256"), []byte("nistp384"), pt), ErrForm},
		"application":   {"sk-ssh-ed25519@openssh.com " + blob([]byte("sk-ssh-ed25519@openssh.com"), ed(t), []byte("ssh:\"\n")), ErrForm},
		"long":          {edKey + " " + strings.Repeat("a", MaxLine), ErrForm},
		"base64":        {"ssh-ed25519 !!!!", ErrForm},
	}
	for name, c := range bad {
		if k, err := Parse(c.line); !errors.Is(err, c.err) {
			t.Errorf("%s: %v (%v)", name, err, k)
		} else if strings.Contains(err.Error(), "b3Blbn") {
			t.Errorf("%s: the error repeats the key", name)
		}
	}
}

func TestCommentIsHarmless(t *testing.T) {
	for in, want := range map[string]string{"jane@desk": "jane@desk", "a\"b,command=x": "a_b_command_x", "\x1b[2J": "__2J", "<script>": "_script_", "\u202eabc": "_abc"} {
		if got := CleanComment(in); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
	if len(CleanComment(strings.Repeat("a", 500))) > maxComment {
		t.Error("a long comment is kept")
	}
	if k, err := Parse("ssh-ed25519 " + blob([]byte("ssh-ed25519"), ed(t)) + ` me",command="/bin/sh`); err != nil || k.Comment != CleanComment(`me",command="/bin/sh`) {
		t.Errorf("a key keeps the comment as it came: %q %v", k.Comment, err)
	}
}

// The fingerprint and the line are those of ssh-keygen, where there is one.
func TestLikeSSHKeygen(t *testing.T) {
	prog, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen here")
	}
	f := filepath.Join(t.TempDir(), "k")
	if out, err := exec.CommandContext(t.Context(), prog, "-q", "-t", "ed25519", "-N", "", "-C", "x y", "-f", f).CombinedOutput(); err != nil { //nolint:gosec // a test
		t.Fatalf("%v: %s", err, out)
	}
	b, err := os.ReadFile(f + ".pub") //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	k, err := Parse(string(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), prog, "-l", "-f", f+".pub").Output() //nolint:gosec // a test
	if err != nil || !strings.Contains(string(out), k.Fingerprint()) || k.Comment != "x y" {
		t.Errorf("%s: %s (%v)", k.Fingerprint(), out, err)
	}
	priv, err := os.ReadFile(f) //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(string(priv)); !errors.Is(err, ErrPrivate) {
		t.Error("the private key was not refused as one")
	}
}
