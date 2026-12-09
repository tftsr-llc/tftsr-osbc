// SPDX-License-Identifier: AGPL-3.0-only

package logfwd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "logship.json")
	if err := os.WriteFile(p, []byte(body), mode); err != nil { //nolint:gosec // a test file
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheDefaults(t *testing.T) {
	c, err := LoadConfig(writeCfg(t, `{"url":"https://collector.example:4318"}`, 0o640))
	if err != nil {
		t.Fatal(err)
	}
	if c.MinPriority != 6 || c.BatchSize != 200 || c.BatchSeconds != 5 || c.FromStart || len(c.Units) != 0 || c.URL != "https://collector.example:4318" {
		t.Errorf("%+v", c)
	}
}

func TestEveryKeyIsRead(t *testing.T) {
	c, err := LoadConfig(writeCfg(t, `{"url":"https://c:4318/otlp","server_name":"otel.example","ca_file":"/a","cert_file":"/b","key_file":"/c","bearer_file":"/d",
		"min_priority":4,"units":["kamailio.service","sshd.service","osbc-api@x.service"],"from_start":true,"batch_size":50,"batch_seconds":2}`, 0o644))
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerName != "otel.example" || c.CAFile != "/a" || c.CertFile != "/b" || c.KeyFile != "/c" || c.BearerFile != "/d" || c.MinPriority != 4 || !c.FromStart ||
		c.BatchSize != 50 || c.BatchSeconds != 2 || len(c.Units) != 3 {
		t.Errorf("%+v", c)
	}
	// priority 0 is a value, not "absent"
	c, err = LoadConfig(writeCfg(t, `{"url":"https://c","min_priority":0}`, 0o640))
	if err != nil || c.MinPriority != 0 {
		t.Errorf("%+v %v", c, err)
	}
}

func TestTheConfigurationIsRefused(t *testing.T) {
	for name, body := range map[string]string{ //nolint:gosec // test data: a URL with a password is a case that must be refused
		"no url":             `{}`,
		"http":               `{"url":"http://c:4318"}`,
		"unknown key":        `{"url":"https://c","insecure":true}`,
		"two documents":      `{"url":"https://c"}{"url":"https://d"}`,
		"not json":           `url: https://c`,
		"trailing text":      `{"url":"https://c"} x`,
		"priority high":      `{"url":"https://c","min_priority":8}`,
		"priority low":       `{"url":"https://c","min_priority":-1}`,
		"batch zero":         `{"url":"https://c","batch_size":0}`,
		"batch huge":         `{"url":"https://c","batch_size":100000}`,
		"seconds zero":       `{"url":"https://c","batch_seconds":0}`,
		"seconds huge":       `{"url":"https://c","batch_seconds":3600}`,
		"unit option":        `{"url":"https://c","units":["--vacuum-size=1"]}`,
		"unit with space":    `{"url":"https://c","units":["a b"]}`,
		"unit with equals":   `{"url":"https://c","units":["a=b"]}`,
		"unit with newline":  `{"url":"https://c","units":["a\nb"]}`,
		"unit with a slash":  `{"url":"https://c","units":["../x"]}`,
		"unit with a quote":  `{"url":"https://c","units":["a'b"]}`,
		"unit empty":         `{"url":"https://c","units":[""]}`,
		"unit too long":      `{"url":"https://c","units":["` + strings.Repeat("a", 300) + `"]}`,
		"units not a list":   `{"url":"https://c","units":"kamailio.service"}`,
		"from_start string":  `{"url":"https://c","from_start":"yes"}`,
		"too many units":     `{"url":"https://c","units":[` + strings.TrimSuffix(strings.Repeat(`"a.service",`, 65), ",") + `]}`,
		"user in the url":    `{"url":"https://user:pw@c:4318"}`,
		"query in the url":   `{"url":"https://c:4318/?token=x"}`,
		"client cert no key": `{"url":"https://c","cert_file":"/b"}`,
	} {
		if _, err := LoadConfig(writeCfg(t, body, 0o640)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheFileRules(t *testing.T) {
	good := `{"url":"https://c"}`
	for _, m := range []os.FileMode{0o660, 0o666, 0o620, 0o602} {
		if _, err := LoadConfig(writeCfg(t, good, m)); err == nil {
			t.Errorf("mode %o accepted", m)
		}
	}
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "absent.json")); !os.IsNotExist(unwrapAll(err)) {
		t.Errorf("an absent file is reported as such: %v", err)
	}
	d := t.TempDir()
	real := filepath.Join(d, "real.json")
	if err := os.WriteFile(real, []byte(good), 0o640); err != nil { //nolint:gosec // a test file
		t.Fatal(err)
	}
	link := filepath.Join(d, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil {
		t.Error("a link was followed")
	}
	if _, err := LoadConfig(d); err == nil {
		t.Error("a directory was read")
	}
	big := writeCfg(t, `{"url":"https://c","units":[]}`+strings.Repeat(" ", 200<<10), 0o640)
	if _, err := LoadConfig(big); err == nil {
		t.Error("a huge file was read")
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error }) //nolint:errorlint // test helper
		if !ok || u.Unwrap() == nil {
			return err
		}
		err = u.Unwrap()
	}
}
