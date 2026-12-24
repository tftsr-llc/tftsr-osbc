// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What decides how the management service starts (its arguments, its certificate and key, and any other file its arguments name) is the host operator's: an
// administrator of the web interface could otherwise turn the forwarding of the audit log off, or open the access list.
func TestTheFilesThatDecideHowTheServiceStartsAreNotReplacedOrRemoved(t *testing.T) {
	r := newRig(t)
	cert, key := certPEM(t, "x", time.Now().Add(time.Hour))
	put := func(area, name string, b []byte) Result {
		return r.do(t, Request{Op: OpPut, Area: area, Name: name, Content: b})
	}
	del := func(area, name string) Result { return r.do(t, Request{Op: OpDelete, Area: area, Name: name}) }
	content := func(name string) []byte {
		switch {
		case strings.HasSuffix(strings.ToLower(name), ".key"):
			return key
		case strings.HasSuffix(strings.ToLower(name), ".crt"), strings.HasSuffix(name, ".pem"):
			return cert
		}
		return []byte("OSBC_API_ARGS=-allow 10.0.0.0/8")
	}
	// on a host that has none of them yet they cannot be made either
	for _, n := range []string{"osbc-api.conf", "api.key", "api.crt", "OSBC-API.conf", "Api.key", "API.crt"} {
		if res := put(AreaChannels, n, content(n)); res.OK {
			t.Errorf("%s was made", n)
		}
		if _, err := os.Lstat(filepath.Join(r.ch, n)); err == nil {
			t.Errorf("%s is there", n)
		}
	}
	conf := "# arguments\nOSBC_API_ARGS='-listen 192.0.2.10:8443 -cert=" + r.ch + "/web.pem -key " + r.ch + "/./api.key -syslog-ca " + r.ch + "/log-ca.pem -syslog-key \"" + r.sso + "/log.key\" -allow 192.0.2.0/24'\n"
	files := map[string]string{"osbc-api.conf": conf, "api.key": string(key), "real.crt": string(cert), "web.pem": string(cert), "log-ca.pem": string(cert), "free.pem": string(cert)}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(r.ch, n), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r.sso, "log.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(r.ch, "real.crt"), filepath.Join(r.ch, "api.crt")); err != nil { // the plain file behind the name
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(r.ch, "api.key"), filepath.Join(r.ch, "same.key")); err != nil {
		t.Fatal(err)
	}
	for _, f := range [][2]string{{AreaChannels, "osbc-api.conf"}, {AreaChannels, "api.key"}, {AreaChannels, "api.crt"}, {AreaChannels, "real.crt"}, {AreaChannels, "same.key"},
		{AreaChannels, "web.pem"}, {AreaChannels, "log-ca.pem"}, {AreaSSO, "log.key"}} {
		p := filepath.Join(r.env.Areas[f[0]], f[1])
		before, _ := os.ReadFile(p) //nolint:gosec // the test's own folder
		if res := put(f[0], f[1], content(f[1])); res.OK || !strings.Contains(res.Error, "in the console") {
			t.Errorf("%s was replaced: %+v", f[1], res)
		}
		if res := del(f[0], f[1]); res.OK {
			t.Errorf("%s was removed", f[1])
		}
		if after, err := os.ReadFile(p); err != nil || string(after) != string(before) { //nolint:gosec // the test's own folder
			t.Errorf("%s changed: %v", f[1], err)
		}
	}
	// the others are as before, and the listing still shows the certificate of the service with its end
	if res := put(AreaChannels, "free.pem", cert); !res.OK {
		t.Errorf("%+v", res)
	}
	if res := del(AreaChannels, "free.pem"); !res.OK {
		t.Errorf("%+v", res)
	}
	seen := false
	for _, f := range r.do(t, Request{Op: OpList}).Files {
		seen = seen || f.Name == "web.pem" && f.NotAfter != nil
	}
	if !seen {
		t.Error("the certificate is not listed")
	}
	// arguments that cannot be read: nothing is known to be free
	if err := os.Remove(filepath.Join(r.ch, "osbc-api.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.ch, "osbc-api.conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if res := put(AreaChannels, "new.pem", cert); res.OK {
		t.Error("a file was written although the arguments of the service cannot be read")
	}
}

// The arguments as systemd reads them: a line goes on after a backslash, quotes and backslashes inside a word are taken out, and the service starts in /.
func TestAFileTheArgumentsNameIsFoundHoweverItIsWritten(t *testing.T) {
	cert, _ := certPEM(t, "x", time.Now().Add(time.Hour))
	for name, spell := range map[string]func(dir string) string{
		"a line that goes on":        func(d string) string { return "-cert " + d + "/we\\\nb.pem" },
		"a backslash":                func(d string) string { return "-cert " + d + "/w\\eb.pem" },
		"a quote inside":             func(d string) string { return "-cert " + d + "/w'eb'.pem" },
		"a double quote and an =":    func(d string) string { return "-cert=\"" + d + "/\"web.pem" },
		"a path that starts nowhere": func(d string) string { return "-cert " + strings.TrimPrefix(d, "/") + "/web.pem" },
		"relative with an =": func(d string) string {
			return "-cert=" + strings.TrimPrefix(d, "/") + "/../" + filepath.Base(d) + "/web.pem"
		},
	} {
		r := newRig(t)
		if err := os.WriteFile(filepath.Join(r.ch, "osbc-api.conf"), []byte("OSBC_API_ARGS="+spell(r.ch)+" -allow 192.0.2.0/24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "web.pem", Content: cert}); res.OK {
			t.Errorf("%s: the certificate of the service was written", name)
		}
		if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "other.pem", Content: cert}); !res.OK {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestArgumentsBehindALinkToNowhereChangeNoFile(t *testing.T) {
	cert, _ := certPEM(t, "x", time.Now().Add(time.Hour))
	r := newRig(t)
	if err := os.Symlink(filepath.Join(t.TempDir(), "gone"), filepath.Join(r.ch, "osbc-api.conf")); err != nil {
		t.Fatal(err)
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "new.pem", Content: cert}); res.OK {
		t.Error("a file was written although the arguments of the service cannot be read")
	}
}
