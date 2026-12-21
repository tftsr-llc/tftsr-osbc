// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secretDir = "/etc/osbc-api" //nolint:gosec // a folder name, not a credential

func TestCheckChannelsDocumentAcceptsAWellFormedFile(t *testing.T) {
	doc := `{"heartbeat_seconds":300,"channels":[
	 {"name":"grafana","type":"otlp","url":"https://otel.example.org:4318","bearer_file":"/etc/osbc-api/otel.token","metrics_every_seconds":60,"min_severity":"minor"},
	 {"name":"loki","type":"syslog","addr":"logs.example.org:6514","ca_file":"/etc/osbc-api/logs-ca.pem"}]}`
	cf, err := CheckChannelsDocument([]byte(doc), secretDir)
	if err != nil || len(cf.Channels) != 2 || cf.HeartbeatSeconds != 300 {
		t.Fatalf("%+v %v", cf, err)
	}
}

func TestCheckChannelsDocumentRefusesWhatTheServiceWouldNotLoadOrShouldNotRead(t *testing.T) {
	ch := func(extra string) string {
		return `{"channels":[{"name":"c","type":"otlp","url":"https://o.example.org"` + extra + `}]}`
	}
	cases := map[string]string{
		"a path outside the folder":    ch(`,"bearer_file":"/etc/shadow"`),
		"a path with a dot dot":        ch(`,"bearer_file":"/etc/osbc-api/../shadow"`),
		"a path in a sub folder":       ch(`,"bearer_file":"/etc/osbc-api/a/b"`),
		"a relative path":              ch(`,"bearer_file":"token"`),
		"the channels file itself":     ch(`,"bearer_file":"/etc/osbc-api/alarms.json"`),
		"a field of another type":      ch(`,"addr":"x:1"`),
		"an unknown field":             ch(`,"colour":"red"`),
		"a bad type":                   `{"channels":[{"name":"c","type":"ftp"}]}`,
		"a bad name":                   `{"channels":[{"name":"Bad Name","type":"syslog","addr":"a:1"}]}`,
		"a duplicate name":             `{"channels":[{"name":"c","type":"syslog","addr":"a:1"},{"name":"c","type":"syslog","addr":"b:1"}]}`,
		"a bad severity":               ch(`,"min_severity":"loud"`),
		"metrics out of range":         ch(`,"metrics_every_seconds":3`),
		"a heartbeat out of range":     `{"heartbeat_seconds":5,"channels":[]}`,
		"data after the document":      `{"channels":[]} {}`,
		"not JSON":                     `channels`,
		"an empty document is not one": ``,
	}
	for name, doc := range cases {
		if _, err := CheckChannelsDocument([]byte(doc), secretDir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many strings.Builder
	many.WriteString(`{"channels":[`)
	for i := 0; i <= MaxChannels; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`{"name":"c` + strings.Repeat("a", i%5) + string(rune('a'+i)) + `","type":"syslog","addr":"a:1"}`)
	}
	many.WriteString(`]}`)
	if _, err := CheckChannelsDocument([]byte(many.String()), secretDir); err == nil {
		t.Error("more channels than the file takes")
	}
}

func TestValidateChannelsBuildsThemTheWayTheServiceDoes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "otel.token"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := `{"channels":[{"name":"o","type":"otlp","url":"https://otel.example.org:4318","bearer_file":"` + filepath.Join(dir, "otel.token") + `"}]}`
	if err := ValidateChannels([]byte(doc), dir, "sbc", "1.0"); err != nil {
		t.Errorf("a channel the service can build: %v", err)
	}
	missing := `{"channels":[{"name":"o","type":"otlp","url":"https://otel.example.org:4318","bearer_file":"` + filepath.Join(dir, "absent.token") + `"}]}`
	if err := ValidateChannels([]byte(missing), dir, "sbc", "1.0"); err == nil {
		t.Error("a bearer file that is not there is found before the service restarts on it")
	}
	http := `{"channels":[{"name":"o","type":"otlp","url":"http://otel.example.org:4318"}]}`
	if err := ValidateChannels([]byte(http), dir, "sbc", "1.0"); err == nil {
		t.Error("plain http")
	}
}
