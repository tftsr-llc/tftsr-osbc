// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

func snmpFiles(t *testing.T, dir string) (auth, priv string) {
	t.Helper()
	return writeFile(t, dir, "auth.pw", "authpassword\n"), writeFile(t, dir, "priv.pw", "privpassword\n")
}

func TestATrapIsSentAsOneUDPDatagramToTheReceiver(t *testing.T) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	engine, _ := hex.DecodeString("80007ed905010203040506")
	s, err := NewSNMP(SNMPConfig{Addr: pc.LocalAddr().String(), User: "osbc", Auth: "sha256", AuthPassFile: ap, Priv: true, PrivPassFile: pp, EngineID: engine, StateFile: filepath.Join(dir, "snmp.json"), Name: "nms"}, "sbc1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.EngineID(), engine) {
		t.Errorf("engine %x", s.EngineID())
	}
	if err := s.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if buf[0] != 0x30 || !bytes.Contains(buf[:n], engine) || !bytes.Contains(buf[:n], []byte("osbc")) {
		t.Errorf("not an SNMPv3 message: %x", buf[:n])
	}
	if bytes.Contains(buf[:n], []byte("license.grace")) {
		t.Error("the alarm's id is in the datagram in the clear: the message is not encrypted")
	}
	ev := sampleEvent()
	ev.Kind = "exploded"
	if err := s.Send(context.Background(), ev); err == nil {
		t.Error("an event of an unknown kind was sent")
	}
}

func TestTheEngineIDIsKeptAndTheBootsCountGoesUp(t *testing.T) {
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	state := filepath.Join(dir, "snmp.json")
	cfg := SNMPConfig{Addr: "127.0.0.1:9", User: "osbc", Auth: "sha256", AuthPassFile: ap, Priv: true, PrivPassFile: pp, StateFile: state}
	a, err := NewSNMP(cfg, "h")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSNMP(cfg, "h")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.EngineID(), b.EngineID()) || len(a.EngineID()) != 13 || a.EngineID()[0]&0x80 == 0 || a.EngineID()[4] != 5 {
		t.Errorf("%x %x", a.EngineID(), b.EngineID())
	}
	raw, err := os.ReadFile(state) //nolint:gosec // the test's own file
	if err != nil || !strings.Contains(string(raw), `"boots":2`) {
		t.Errorf("%s %v", raw, err)
	}
	if fi, _ := os.Stat(state); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	// an engine ID that is configured wins and is kept
	cfg.EngineID, _ = hex.DecodeString("8000000005aabbccddeeff")
	c, err := NewSNMP(cfg, "h")
	if err != nil || !bytes.Equal(c.EngineID(), cfg.EngineID) {
		t.Errorf("%v %x", err, c.EngineID())
	}
	// a damaged or open state file is refused
	if err := os.WriteFile(state, []byte(`{"engine_id":"zz"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.EngineID = nil
	if _, err := NewSNMP(cfg, "h"); err == nil {
		t.Error("a damaged state file was accepted")
	}
	if err := os.WriteFile(state, []byte(`{"engine_id":"80007ed905010203040506","boots":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o644); err != nil { //nolint:gosec // the test makes a readable file on purpose
		t.Fatal(err)
	}
	if _, err := NewSNMP(cfg, "h"); err == nil {
		t.Error("a state file others can read was accepted")
	}
}

func TestAnSNMPv3ChannelIsReadStrictly(t *testing.T) {
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	one := func(extra string) string {
		return `{"channels":[{"name":"nms","type":"snmpv3","addr":"127.0.0.1:162","user":"osbc","auth":"sha256","auth_password_file":"` + ap + `","priv_password_file":"` + pp + `"` + extra + `}]}`
	}
	state := t.TempDir()
	chans, err := LoadChannels(writeFile(t, dir, "ok.json", one(`,"min_severity":"major"`)), "sbc1", "v", state)
	if err != nil || len(chans) != 1 || chans[0].Name != "nms" {
		t.Fatalf("%v %+v", err, chans)
	}
	if _, err := os.Stat(filepath.Join(state, "snmpv3-nms.json")); err != nil {
		t.Errorf("the engine state was not kept: %v", err)
	}
	if _, err := LoadChannels(writeFile(t, dir, "none.json", `{"channels":[{"name":"nms","type":"snmpv3","addr":"127.0.0.1:162","user":"osbc","auth":"sha256","auth_password_file":"`+ap+`","priv":"none"}]}`), "sbc1", "v", t.TempDir()); err != nil {
		t.Errorf("authenticated without encryption: %v", err)
	}
	for name, extra := range map[string]string{
		"md5":               `,"auth":"md5"`,
		"des":               `,"priv":"des"`,
		"a url":             `,"url":"https://x/"`,
		"a ca file":         `,"ca_file":"` + ap + `"`,
		"a bad engine id":   `,"engine_id":"xyz"`,
		"a short engine id": `,"engine_id":"8000"`,
		"metrics":           `,"metrics_every_seconds":30`,
		"a bad enterprise":  `,"enterprise":"1.3.x"`,
	} {
		body := one(extra)
		if name == "md5" {
			body = strings.Replace(one(""), `"auth":"sha256"`, `"auth":"md5"`, 1)
		}
		if _, err := LoadChannels(writeFile(t, dir, "bad.json", body), "sbc1", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// no password file: refused (never a message without authentication); priv without its password file as well
	for name, body := range map[string]string{ //nolint:gosec // names of test cases, not credentials
		"no auth password": `{"channels":[{"name":"nms","type":"snmpv3","addr":"h:162","user":"osbc","auth":"sha256"}]}`,
		"no priv password": `{"channels":[{"name":"nms","type":"snmpv3","addr":"h:162","user":"osbc","auth":"sha256","auth_password_file":"` + ap + `"}]}`,
		"no address":       `{"channels":[{"name":"nms","type":"snmpv3","user":"osbc","auth":"sha256","auth_password_file":"` + ap + `","priv_password_file":"` + pp + `"}]}`,
	} {
		if _, err := LoadChannels(writeFile(t, dir, "bad2.json", body), "sbc1", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTextsAreCutToWhatAnSnmpAdminStringHolds(t *testing.T) {
	long := strings.Repeat("é", 200) // 400 octets
	got := clip255(long)
	if len(got) > 255 || !utf8.ValidString(got) || !strings.HasPrefix(long, got) || len(got) < 254 {
		t.Errorf("%d octets, valid %v", len(got), utf8.ValidString(got))
	}
	if clip255("short") != "short" {
		t.Error("a short text was changed")
	}
}

func TestSNMPv3SettingsOnAnotherTypeAreRefused(t *testing.T) {
	dir := t.TempDir()
	ap, _ := snmpFiles(t, dir)
	for _, c := range []string{
		`{"name":"a","type":"syslog","addr":"nms:162","auth":"sha256","auth_password_file":"` + ap + `"}`,
		`{"name":"a","type":"webhook","url":"https://x/h","user":"osbc","secret_file":"` + ap + `"}`,
		`{"name":"a","type":"influxdb","url":"https://x/","org":"o","bucket":"b","token_file":"` + ap + `","engine_id":"80007ed905aabbccdd"}`,
		`{"name":"a","type":"otlp","url":"https://x/","enterprise":"1.3.6.1.4.1.1"}`,
		`{"name":"a","type":"syslog","addr":"nms:162","url":"https://x/"}`,
	} {
		if _, err := LoadChannels(writeFile(t, dir, "x.json", `{"channels":[`+c+`]}`), "h", "v", t.TempDir()); err == nil {
			t.Errorf("accepted: %s", c)
		}
	}
}

func TestARefusedSNMPConfigurationLeavesNoState(t *testing.T) {
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	state := filepath.Join(dir, "s.json")
	bad, _ := hex.DecodeString("80000001") // too short for an engine ID
	cfg := SNMPConfig{Addr: "127.0.0.1:9", User: "osbc", Auth: "sha256", AuthPassFile: ap, Priv: true, PrivPassFile: pp, EngineID: bad, StateFile: state}
	if _, err := NewSNMP(cfg, "h"); err == nil {
		t.Fatal("a short engine ID was accepted")
	}
	if _, err := os.Stat(state); err == nil {
		t.Error("a refused configuration left a state file")
	}
	cfg.EngineID = nil
	if _, err := NewSNMP(cfg, "h"); err != nil {
		t.Errorf("a good configuration after a refused one: %v", err)
	}
	// equal passwords are refused
	cfg.PrivPassFile = ap
	if _, err := NewSNMP(cfg, "h"); err == nil {
		t.Error("equal authentication and privacy passwords were accepted")
	}
}

func TestClipKeepsTheGoodPartOfInvalidUTF8(t *testing.T) {
	in := "ab\xffcd" + strings.Repeat("x", 300)
	got := clip255(in)
	if !utf8.ValidString(got) || len(got) > 255 || !strings.HasPrefix(got, "ab\uFFFDcd") || len(got) < 250 {
		t.Errorf("%d %q", len(got), got[:10])
	}
}

func TestInformChannelsAreReadStrictly(t *testing.T) {
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	one := func(extra string) string {
		return `{"channels":[{"name":"nms","type":"snmpv3","addr":"127.0.0.1:162","user":"osbc","auth":"sha256","auth_password_file":"` + ap + `","priv_password_file":"` + pp + `"` + extra + `}]}`
	}
	state := t.TempDir()
	if _, err := LoadChannels(writeFile(t, dir, "ok.json", one(`,"notify":"inform"`)), "h", "v", state); err != nil {
		t.Fatalf("an inform channel: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "snmpv3-nms.json")); err == nil {
		t.Error("an inform channel keeps an engine state: the receiver is the authoritative engine")
	}
	if _, err := LoadChannels(writeFile(t, dir, "trap.json", one(`,"notify":"trap"`)), "h", "v", t.TempDir()); err != nil {
		t.Errorf("an explicit trap channel: %v", err)
	}
	for name, extra := range map[string]string{
		"an unknown notify": `,"notify":"poll"`,
		"an engine id":      `,"notify":"inform","engine_id":"80007ed905010203040506"`,
	} {
		if _, err := LoadChannels(writeFile(t, dir, "bad.json", one(extra)), "h", "v", t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := LoadChannels(writeFile(t, dir, "syslog.json", `{"channels":[{"name":"a","type":"syslog","addr":"h:514","notify":"inform"}]}`), "h", "v", t.TempDir()); err == nil {
		t.Error("notify on a syslog channel was accepted")
	}
}

func TestAnErrorStatusOfTheReceiverIsAnEventItRefused(t *testing.T) {
	var rj *Rejected
	if err := informError(&snmpv3.ResponseError{Status: 1}); !errors.As(err, &rj) || rj.Status != 1 {
		t.Errorf("%v", err)
	}
	other := errors.New("no answer")
	if err := informError(other); !errors.Is(err, other) || errors.As(err, &rj) {
		t.Errorf("%v", err)
	}
	if informError(nil) != nil {
		t.Error("nil")
	}
}
