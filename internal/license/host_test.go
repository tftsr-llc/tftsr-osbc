// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTheVendorKeyIsAValidEd25519PublicKeyCompiledIn(t *testing.T) {
	k, err := VendorKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k) != ed25519.PublicKeySize {
		t.Fatalf("the embedded vendor key is %d bytes", len(k))
	}
	k2, _ := VendorKey()
	if k2 == nil || &k2[0] == &k[0] {
		t.Error("the key is handed out as a shared slice: a caller could change it for every other")
	}
}

func TestHostIDIsStableDerivedFromSeveralSourcesAndNeverTheRawMachineID(t *testing.T) {
	files := map[string]string{"/etc/machine-id": "0123456789abcdef0123456789abcdef\n", "/sys/class/dmi/id/product_uuid": "AAAA-BBBB\n"}
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	a, err := hostIDFrom(read)
	if err != nil || len(a) != 32 || a != NormalizeHostID(a) {
		t.Fatalf("%q %v", a, err)
	}
	if strings.Contains(a, "0123456789abcdef") {
		t.Error("the machine id is in the host id as it is")
	}
	if b, _ := hostIDFrom(read); b != a {
		t.Error("not stable")
	}
	files["/sys/class/dmi/id/product_uuid"] = "CCCC"
	if c, _ := hostIDFrom(read); c == a {
		t.Error("a change of the hardware identity does not change the host id")
	}
	delete(files, "/sys/class/dmi/id/product_uuid")
	if d, err := hostIDFrom(read); err != nil || d == "" || d == a {
		t.Errorf("without the hardware id only the machine id counts: %q %v", d, err)
	}
	delete(files, "/etc/machine-id")
	if _, err := hostIDFrom(read); err == nil {
		t.Error("no source at all gave a host id")
	}
	files["/etc/machine-id"] = "\n"
	if _, err := hostIDFrom(read); err == nil {
		t.Error("an empty machine id gave a host id")
	}
}

func signed(t *testing.T, e Entitlements) (blob string, pub ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob, err = Sign(priv, e)
	if err != nil {
		t.Fatal(err)
	}
	return blob, pub
}

func ent(host string, expires time.Time) Entitlements {
	return Entitlements{Version: currentVersion, ID: "lic-1", Edition: EditionEnterprise, HostID: host, MaxSessions: 200,
		Features: []Feature{FeatureCore, FeatureHA, FeatureNENA}, IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Expires: expires}
}

func TestLoadFileGivesTheFreeTierWithoutAFileAndTheEntitlementsWithAGoodOne(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "license.lic")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	st, err := LoadFile(p, nil, "host", now)
	if err != nil || st.State != StateFree || st.Entitlements.MaxSessions != FreeSessions {
		t.Fatalf("no file: %+v %v", st, err)
	}
	blob, pub := signed(t, ent("host1", now.Add(24*time.Hour)))
	if err := os.WriteFile(p, []byte(blob+"\n"), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	st, err = LoadFile(p, pub, "host1", now)
	if err != nil || st.State != StateActive || !st.Entitlements.Has(FeatureHA) || st.Entitlements.MaxSessions != 200 {
		t.Fatalf("a good license: %+v %v", st, err)
	}
	st, _ = LoadFile(p, pub, "host1", now.Add(48*time.Hour))
	if st.State != StateGrace || !st.Entitlements.Has(FeatureHA) {
		t.Errorf("an expired license is in grace and still works: %+v", st)
	}
	st, _ = LoadFile(p, pub, "host1", now.Add(48*time.Hour+GracePeriod))
	if st.State != StateExpired || st.Entitlements.Has(FeatureHA) || st.Entitlements.MaxSessions != FreeSessions {
		t.Errorf("past the grace period the free tier applies: %+v", st)
	}
}

func TestLoadFileRefusesWhatIsNotAnHonestLicenseAndSaysSoWithTheFreeTier(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "license.lic")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	blob, pub := signed(t, ent("host1", now.Add(time.Hour)))
	if err := os.WriteFile(p, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		pub  ed25519.PublicKey
		host string
	}{"another key": {other, "host1"}, "another host": {pub, "host2"}} {
		st, err := LoadFile(p, c.pub, c.host, now)
		if !errors.Is(err, ErrInvalid) || st.State != StateFree || st.Entitlements.Has(FeatureHA) {
			t.Errorf("%s: %+v %v", name, st, err)
		}
	}
	// a license of another host is refused with the free tier: the reason is for the log, not for the peer
	if err := os.WriteFile(p, []byte(strings.Repeat("x", maxFile+1)), 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if st, err := LoadFile(p, pub, "host1", now); err == nil || st.State != StateFree {
		t.Errorf("a file over the limit: %+v %v", st, err)
	}
	link := filepath.Join(dir, "link.lic")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if st, err := LoadFile(link, pub, "host1", now); err == nil || st.State != StateFree {
		t.Errorf("a link: %+v %v", st, err)
	}
	if st, err := LoadFile(dir, pub, "host1", now); err == nil || st.State != StateFree {
		t.Errorf("a directory: %+v %v", st, err)
	}
}

// ---- the review's findings -------------------------------------------------------------------------

func TestSysfsFilesAreReadEvenThoughTheyReportASizeOf4096(t *testing.T) {
	p := "/sys/class/net/lo/address" // a pseudo file: st_size is 4096, the content a few bytes
	fi, err := os.Stat(p)
	if err != nil || fi.Size() <= 256 {
		t.Skip("no sysfs file with a misleading size here")
	}
	b, err := readSmall(p, 256)
	if err != nil || len(b) == 0 || len(b) > 256 {
		t.Errorf("a size-bounded reader that trusts st_size skips every sysfs file: %q %v", b, err)
	}
}

func TestAnIdentitySourceThatCannotBeReadIsNotTheSameAsOneThatIsNotThere(t *testing.T) {
	files := map[string]string{"/etc/machine-id": "0123456789abcdef0123456789abcdef\n"}
	read := func(p string) ([]byte, error) {
		if p == productUUIDFile {
			return nil, os.ErrPermission
		}
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	if _, err := hostIDFrom(read); err == nil {
		t.Error("a hardware id that exists and cannot be read was left out: the id would differ between users and could be forged by being unreadable")
	}
	read2 := func(p string) ([]byte, error) {
		if p == productUUIDFile {
			return nil, os.ErrNotExist
		}
		return []byte(files["/etc/machine-id"]), nil
	}
	if id, err := hostIDFrom(read2); err != nil || id == "" {
		t.Errorf("a machine without a DMI uuid (a container, some hosts): %q %v", id, err)
	}
}

func TestALicenseFileOrItsDirectoryThatOthersCanWriteIsRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "license.lic")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	blob, pub := signed(t, ent("host1", now.Add(time.Hour)))
	if err := os.WriteFile(p, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	if st, err := LoadFile(p, pub, "host1", now); err != nil || st.State != StateActive {
		t.Fatalf("%+v %v", st, err)
	}
	if err := os.Chmod(p, 0o664); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if st, err := LoadFile(p, pub, "host1", now); err == nil || st.State != StateFree {
		t.Errorf("a license the group can write: %+v %v", st, err)
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if st, err := LoadFile(p, pub, "host1", now); err == nil || st.State != StateFree {
		t.Errorf("a license in a directory others can write: %+v %v", st, err)
	}
}

func TestThePublishedStateCarriesWhatTheRootHelperKnowsAndIsReadBackStrictly(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "status.json")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour)
	st := Status{State: StateGrace, Entitlements: Entitlements{Edition: EditionEnterprise, MaxSessions: 250}, Expires: exp, GraceEnds: exp.Add(GracePeriod)}
	if err := Publish(out, st, now); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("%v %v", fi, err)
	}
	got, err := ReadPublished(out, now.Add(time.Minute))
	if err != nil || got.State != StateGrace || got.Edition != EditionEnterprise || got.MaxSessions != 250 || !got.Expires.Equal(exp) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadPublished(out, now.Add(3*PublishMaxAge)); err == nil {
		t.Error("a state nobody has refreshed for a long time was believed")
	}
	if _, err := ReadPublished(filepath.Join(dir, "none.json"), now); err == nil {
		t.Error("a missing state")
	}
	if err := os.WriteFile(out, []byte(`{"state":"active","surprise":1}`), 0o644); err != nil { //nolint:gosec // not secret
		t.Fatal(err)
	}
	if _, err := ReadPublished(out, now); err == nil {
		t.Error("a state with an unknown field")
	}
	if err := os.WriteFile(out, []byte(`{"state":"platinum","checked":"2026-06-01T12:00:00Z"}`), 0o644); err != nil { //nolint:gosec // not secret
		t.Fatal(err)
	}
	if _, err := ReadPublished(out, now); err == nil {
		t.Error("a state that is not one of ours")
	}
	if err := os.WriteFile(out, []byte(`{"state":"active","checked":"2026-06-01T12:00:00Z"}`), 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := ReadPublished(out, now); err == nil {
		t.Error("a state file that others can write")
	}
}

func TestThePublishedStateCarriesTheV2StatesTheUnlimitedFlagAndTheEndOfUpdates(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "status.json")
	until := now.Add(100 * 24 * time.Hour)
	ent := Entitlements{Version: 2, Edition: EditionPSAP, Unlimited: true, MaxSessions: UnlimitedSessions, Perpetual: true}
	for _, state := range []State{StateSupportEnded, StateBuildGrace, StateBuildNotCovered} {
		st := Status{State: state, Entitlements: ent, GraceEnds: now.Add(24 * time.Hour), UpdatesUntil: until}
		if err := Publish(file, st, now); err != nil {
			t.Fatal(err)
		}
		p, err := ReadPublished(file, now)
		if err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		if p.State != state || !p.Unlimited || p.MaxSessions != 0 || !p.UpdatesUntil.Equal(until) || p.Edition != EditionPSAP {
			t.Errorf("%s: %+v", state, p)
		}
	}
	// a limited license publishes its number and no unlimited flag
	if err := Publish(file, Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 200}}, now); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.Unlimited || p.MaxSessions != 200 || !p.UpdatesUntil.IsZero() {
		t.Errorf("%+v %v", p, err)
	}
	// a state this build does not know is still refused
	if err := os.WriteFile(file, []byte(`{"state":"vip","edition":"x","max_sessions":1,"checked":"`+now.Format(time.RFC3339)+`"}`), 0o644); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	if _, err := ReadPublished(file, now); err == nil {
		t.Error("an unknown state was read")
	}
}

func TestAPublishedStateThatContradictsItselfIsNotBelieved(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	at := now.Format(time.RFC3339)
	for name, body := range map[string]string{
		"unlimited with a number":  `{"state":"active","edition":"psap","max_sessions":500,"unlimited":true,"checked":"` + at + `"}`,
		"negative sessions":        `{"state":"active","edition":"business","max_sessions":-1,"checked":"` + at + `"}`,
		"huge sessions":            `{"state":"active","edition":"business","max_sessions":99999999,"checked":"` + at + `"}`,
		"an unknown edition":       `{"state":"active","edition":"vip\u001b[31m","max_sessions":5,"checked":"` + at + `"}`,
		"updates on the free tier": `{"state":"free","edition":"community","max_sessions":5,"updates_until":"2027-01-01T00:00:00Z","checked":"` + at + `"}`,
		"updates on a grace state": `{"state":"grace","edition":"business","max_sessions":5,"updates_until":"2027-01-01T00:00:00Z","checked":"` + at + `"}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
	for _, ed := range []string{"business", "psap", "evaluation", "lab", "enterprise", "community"} {
		body := `{"state":"active","edition":"` + ed + `","max_sessions":5,"checked":"` + at + `"}`
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err != nil {
			t.Errorf("%s: %v", ed, err)
		}
	}
}

func TestAClockLockTakesTheLicensedFeaturesAwayAndARollbackDoesNot(t *testing.T) {
	st := Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 200}, Expires: now.Add(24 * time.Hour)}
	if got := WithClock(st, ClockReport{Mode: ClockOK}); got.State != StateActive || got.Entitlements.MaxSessions != 200 {
		t.Errorf("ok: %+v", got)
	}
	if got := WithClock(st, ClockReport{Mode: ClockRollback, Behind: 40 * 24 * time.Hour}); got.State != StateActive || got.Entitlements.MaxSessions != 200 {
		t.Errorf("a rollback in its grace changes nothing: %+v", got)
	}
	got := WithClock(st, ClockReport{Mode: ClockLocked})
	if got.State != StateClockLocked || got.Entitlements.MaxSessions != Free().MaxSessions || got.Entitlements.Edition != Free().Edition || got.Entitlements.Has(FeatureNENA) {
		t.Errorf("locked: %+v", got)
	}
	if !got.Expires.Equal(st.Expires) {
		t.Errorf("the expiry of the license is still shown: %+v", got)
	}
}

func TestThePublishedStateCarriesTheClockAndIsReadBackStrictly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	st := Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 200}}
	rep := ClockReport{Mode: ClockRollback, Behind: 40 * 24 * time.Hour, Since: now.Add(-time.Hour), GraceEnds: now.Add(29 * 24 * time.Hour), Tampered: true,
		AckedAt: now.Add(-100 * 24 * time.Hour), AckedBy: "alice"}
	if err := PublishWithClock(file, st, now, rep); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPublished(file, now)
	if err != nil || p.Clock == nil || p.Clock.Mode != ClockRollback || p.Clock.BehindSeconds != 40*24*3600 || !p.Clock.Tampered || p.Clock.AckedBy != "alice" ||
		!p.Clock.GraceEnds.Equal(rep.GraceEnds) || !p.Clock.Since.Equal(rep.Since) || !p.Clock.AckedAt.Equal(rep.AckedAt) {
		t.Fatalf("%+v %v", p, err)
	}
	// a fine clock says nothing, unless it was acknowledged once
	if err := PublishWithClock(file, st, now, ClockReport{Mode: ClockOK}); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.Clock != nil {
		t.Errorf("%+v %v", p, err)
	}
	if err := PublishWithClock(file, st, now, ClockReport{Mode: ClockOK, AckedAt: now, AckedBy: "bob"}); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.Clock == nil || p.Clock.Mode != ClockOK || p.Clock.AckedBy != "bob" {
		t.Errorf("%+v %v", p, err)
	}
	// a lock is published as the state it is
	if err := PublishWithClock(file, WithClock(st, ClockReport{Mode: ClockLocked}), now, ClockReport{Mode: ClockLocked}); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.State != StateClockLocked || p.Clock == nil || p.Clock.Mode != ClockLocked || p.MaxSessions != Free().MaxSessions {
		t.Errorf("%+v %v", p, err)
	}
	// Publish without a clock is as it was
	if err := Publish(file, st, now); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.Clock != nil || p.State != StateActive {
		t.Errorf("%+v %v", p, err)
	}
}

func TestAPublishedClockThatContradictsItselfIsNotBelieved(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	at := now.Format(time.RFC3339)
	head := func(state string) string {
		return `{"state":"` + state + `","edition":"community","max_sessions":5,"checked":"` + at + `","clock":`
	}
	for name, body := range map[string]string{
		"a lock in an active license":   head("active") + `{"mode":"locked"}}`,
		"a locked state without a lock": head("clock_locked") + `{"mode":"rollback"}}`,
		"a locked state with no clock":  `{"state":"clock_locked","edition":"community","max_sessions":5,"checked":"` + at + `"}`,
		"an unknown mode":               head("active") + `{"mode":"panic"}}`,
		"an empty mode":                 head("active") + `{"mode":""}}`,
		"an escape in the name":         head("active") + `{"mode":"ok","acked_by":"a\u001b[2Jb"}}`,
		"a long name":                   head("active") + `{"mode":"ok","acked_by":"` + strings.Repeat("a", 65) + `"}}`,
		"behind a negative time":        head("active") + `{"mode":"rollback","behind_seconds":-5}}`,
		"an unknown field":              head("active") + `{"mode":"ok","x":1}}`,
		"behind in a fine clock":        head("active") + `{"mode":"ok","behind_seconds":5}}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
}

func TestTheClockNoticeSaysWhatIsWrongHowLongItWorksAndHowToFixIt(t *testing.T) {
	roll := ClockNotice(&PublishedClock{Mode: ClockRollback, BehindSeconds: 40*24*3600 + 3600, GraceEnds: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)})
	for _, want := range []string{"40 days", "2027-01-05", "time synchronisation", "ack-clock", "every feature"} {
		if !strings.Contains(roll, want) {
			t.Errorf("the rollback notice lacks %q: %s", want, roll)
		}
	}
	lock := ClockNotice(&PublishedClock{Mode: ClockLocked, BehindSeconds: 3 * 24 * 3600})
	for _, want := range []string{"free tier", "ack-clock", "time synchronisation"} {
		if !strings.Contains(lock, want) {
			t.Errorf("the lock notice lacks %q: %s", want, lock)
		}
	}
	tamper := ClockNotice(&PublishedClock{Mode: ClockRollback, Tampered: true, GraceEnds: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)})
	if !strings.Contains(tamper, "record") || strings.Contains(tamper, "behind") {
		t.Errorf("a tamper has no time to say it is behind: %s", tamper)
	}
	if ClockNotice(nil) != "" || ClockNotice(&PublishedClock{Mode: ClockOK}) != "" {
		t.Error("a fine clock has no notice")
	}
}

func TestALockedPerpetualLicenseStillShowsItsEndOfUpdates(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	until := now.Add(100 * 24 * time.Hour)
	st := Status{State: StateSupportEnded, Entitlements: Entitlements{Version: 2, Edition: EditionPSAP, Unlimited: true, MaxSessions: UnlimitedSessions, Perpetual: true}, UpdatesUntil: until}
	rep := ClockReport{Mode: ClockLocked}
	if err := PublishWithClock(file, WithClock(st, rep), now, rep); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.State != StateClockLocked || !p.UpdatesUntil.Equal(until) || p.Unlimited {
		t.Errorf("%+v %v", p, err)
	}
}

func TestAFineClockWithAGraceUsedIsPublishedAndSaysSo(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	st := Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 200}}
	if err := PublishWithClock(file, st, now, ClockReport{Mode: ClockOK, Used: 10 * 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPublished(file, now)
	if err != nil || p.Clock == nil || p.Clock.Mode != ClockOK || p.Clock.GraceUsedSeconds != 10*24*3600 {
		t.Fatalf("%+v %v", p, err)
	}
	n := ClockNotice(p.Clock)
	for _, want := range []string{"10 of the 30 days", "ack-clock"} {
		if !strings.Contains(n, want) {
			t.Errorf("lacks %q: %s", want, n)
		}
	}
	if err := os.WriteFile(file, []byte(`{"state":"active","edition":"business","max_sessions":5,"checked":"`+now.Format(time.RFC3339)+`","clock":{"mode":"ok","grace_used_seconds":-1}}`), 0o644); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	if _, err := ReadPublished(file, now); err == nil {
		t.Error("a negative grace used was believed")
	}
}

func TestTheClockNoticeNeverStartsWithAColonAndSaysLessThanADay(t *testing.T) {
	n := ClockNotice(&PublishedClock{Mode: ClockRollback, GraceEnds: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)})
	if strings.HasPrefix(n, ":") || !strings.Contains(n, "behind the highest time") {
		t.Errorf("%q", n)
	}
	n = ClockNotice(&PublishedClock{Mode: ClockLocked})
	if strings.HasPrefix(n, ":") {
		t.Errorf("%q", n)
	}
	n = ClockNotice(&PublishedClock{Mode: ClockOK, GraceUsedSeconds: 3600})
	if strings.Contains(n, "0 of the") || !strings.Contains(n, "less than a day") {
		t.Errorf("%q", n)
	}
}

func TestAPublishedStateIsBelievedForTwentyMinutesAndNotLonger(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	if err := Publish(file, Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 5}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublished(file, now.Add(19*time.Minute)); err != nil {
		t.Errorf("19 minutes: %v", err)
	}
	if _, err := ReadPublished(file, now.Add(21*time.Minute)); err == nil {
		t.Error("21 minutes: a state that three looks have not refreshed was believed")
	}
	// the publisher runs every five minutes: the limit must leave room for a few missed runs and not for hours
	if PublishMaxAge < 3*5*time.Minute || PublishMaxAge > 30*time.Minute {
		t.Errorf("%v", PublishMaxAge)
	}
}

// A perpetual license does not depend on the clock (its covered builds never expire), so the clock guard never switches its features off; the states
// that are judged by the clock (a term license, and a perpetual one in build_grace) still are.
func TestOnlyALicenseThatDependsOnTheClockIsLocked(t *testing.T) {
	term := Entitlements{Edition: EditionBusiness, MaxSessions: 200, Features: []Feature{FeatureCore, FeatureNENA}}
	perp := Entitlements{Version: 2, Edition: EditionPSAP, Unlimited: true, MaxSessions: UnlimitedSessions, Perpetual: true, Features: []Feature{FeatureCore, FeatureNENA}}
	locked := ClockReport{Mode: ClockLocked}
	for name, c := range map[string]struct {
		st   Status
		lock bool
	}{
		"a term license":                      {Status{State: StateActive, Entitlements: term}, true},
		"a term license in its grace":         {Status{State: StateGrace, Entitlements: term}, true},
		"an expired term license":             {Status{State: StateExpired, Entitlements: Free()}, false}, // nothing licensed is left to take
		"a perpetual license":                 {Status{State: StateActive, Entitlements: perp}, false},
		"a perpetual license, support ended":  {Status{State: StateSupportEnded, Entitlements: perp}, false},
		"a perpetual license, build not held": {Status{State: StateBuildNotCovered, Entitlements: Free()}, false},
		"a perpetual license in build grace":  {Status{State: StateBuildGrace, Entitlements: perp}, true},
		"no license":                          {Status{State: StateFree, Entitlements: Free()}, false},
	} {
		rep := ClockFor(c.st, locked)
		got := WithClock(c.st, rep)
		if (got.State == StateClockLocked) != c.lock {
			t.Errorf("%s: locked = %v, want %v (%+v)", name, got.State == StateClockLocked, c.lock, got)
		}
		if !c.lock && (got.State != c.st.State || got.Entitlements.MaxSessions != c.st.Entitlements.MaxSessions || len(got.Entitlements.Features) != len(c.st.Entitlements.Features)) {
			t.Errorf("%s: changed: %+v", name, got)
		}
		if rep.Exempt == c.lock {
			t.Errorf("%s: exempt = %v", name, rep.Exempt)
		}
	}
}

func TestAPerpetualLicenseIsPublishedWithAClockThatLocksNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	perp := Entitlements{Version: 2, Edition: EditionPSAP, Unlimited: true, MaxSessions: UnlimitedSessions, Perpetual: true}
	st := Status{State: StateActive, Entitlements: perp}
	for name, mode := range map[string]ClockMode{"a rollback": ClockRollback, "a lock": ClockLocked} {
		rep := ClockFor(st, ClockReport{Mode: mode, Behind: 40 * 24 * time.Hour, GraceEnds: now.Add(24 * time.Hour)})
		if err := PublishWithClock(file, WithClock(st, rep), now, rep); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		p, err := ReadPublished(file, now)
		if err != nil || p.State != StateActive || !p.Unlimited || p.Clock == nil || !p.Clock.NoLock || p.Clock.Mode != mode {
			t.Fatalf("%s: %+v %v", name, p, err)
		}
		n := ClockNotice(p.Clock)
		if !strings.Contains(n, "decides no licensed feature") || strings.Contains(n, "free tier") || !strings.Contains(n, "ack-clock") {
			t.Errorf("%s: the notice must not threaten a lock: %s", name, n)
		}
	}
	// a fine clock with a grace used is nothing to say to a license that does not depend on the clock
	if n := ClockNotice(&PublishedClock{Mode: ClockOK, GraceUsedSeconds: 3600, NoLock: true}); n != "" {
		t.Errorf("%q", n)
	}
	// a state that says clock_locked cannot belong to a clock that locks nothing, and a lock without the state is believed only with no_lock
	at := now.Format(time.RFC3339)
	for name, body := range map[string]string{
		"clock_locked with no_lock":      `{"state":"clock_locked","edition":"community","max_sessions":5,"checked":"` + at + `","clock":{"mode":"locked","no_lock":true}}`,
		"locked mode with another state": `{"state":"active","edition":"psap","max_sessions":5,"checked":"` + at + `","clock":{"mode":"locked"}}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
}

// A license the clock cannot lock shows no end of a grace (nothing happens at that date), and says nothing of a used grace.
func TestAnExemptClockShowsNoGraceEndAndNothingOfAUsedGrace(t *testing.T) {
	perp := Status{State: StateActive, Entitlements: Entitlements{Version: 2, Edition: EditionPSAP, Unlimited: true, MaxSessions: UnlimitedSessions, Perpetual: true}}
	c := PublishedClockOf(ClockFor(perp, ClockReport{Mode: ClockRollback, Behind: 3 * 24 * time.Hour, GraceEnds: now.Add(24 * time.Hour)}))
	if c == nil || !c.NoLock || !c.GraceEnds.IsZero() {
		t.Errorf("%+v", c)
	}
	if got := PublishedClockOf(ClockFor(perp, ClockReport{Mode: ClockOK, Used: time.Hour})); got != nil {
		t.Errorf("a fine clock with a used grace, for a license the clock cannot lock: %+v", got)
	}
	// a term license keeps its grace end
	term := Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 5}}
	if c := PublishedClockOf(ClockFor(term, ClockReport{Mode: ClockRollback, GraceEnds: now.Add(24 * time.Hour)})); c == nil || c.NoLock || c.GraceEnds.IsZero() {
		t.Errorf("%+v", c)
	}
}

// The words for a host where the clock decides nothing are the same whatever the reason: a perpetual license, no license, or features that are off already.
func TestTheNoLockNoticeDoesNotClaimALicense(t *testing.T) {
	for name, st := range map[string]Status{
		"no license":       {State: StateFree, Entitlements: Free()},
		"an expired term":  {State: StateExpired, Entitlements: Free()},
		"a build not held": {State: StateBuildNotCovered, Entitlements: Free()},
	} {
		n := ClockNotice(PublishedClockOf(ClockFor(st, ClockReport{Mode: ClockLocked, Behind: 3 * 24 * time.Hour})))
		if strings.Contains(n, "this license") || strings.Contains(n, "free tier") || !strings.Contains(n, "decides no licensed feature") {
			t.Errorf("%s: %s", name, n)
		}
	}
}

func TestAPublishedNoLockForALicenseTheClockDecidesIsNotBelieved(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	at := now.Format(time.RFC3339)
	for name, body := range map[string]string{
		"build_grace":     `{"state":"build_grace","edition":"psap","max_sessions":0,"unlimited":true,"checked":"` + at + `","clock":{"mode":"locked","no_lock":true}}`,
		"an active term":  `{"state":"active","edition":"business","max_sessions":5,"expires":"2027-01-01T00:00:00Z","checked":"` + at + `","clock":{"mode":"locked","no_lock":true}}`,
		"a term in grace": `{"state":"grace","edition":"business","max_sessions":5,"expires":"2026-05-01T00:00:00Z","grace_ends":"2027-01-01T00:00:00Z","checked":"` + at + `","clock":{"mode":"rollback","no_lock":true}}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
	// the perpetual license it is written for is believed
	ok := `{"state":"active","edition":"psap","max_sessions":0,"unlimited":true,"checked":"` + at + `","clock":{"mode":"locked","no_lock":true}}`
	if err := os.WriteFile(file, []byte(ok), 0o644); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	if _, err := ReadPublished(file, now); err != nil {
		t.Errorf("%v", err)
	}
}

func TestThePublishedStateCarriesTheTimeSourcesAndIsReadBackStrictly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	term := Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 5}}
	if err := PublishFull(file, term, now, ClockReport{Mode: ClockOK}, TimeSources{State: TimeSourcesUnexpected, Offending: []string{"server", "pool"}}); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPublished(file, now)
	if err != nil || p.TimeSources == nil || p.TimeSources.State != TimeSourcesUnexpected || strings.Join(p.TimeSources.Offending, ",") != "server,pool" {
		t.Fatalf("%+v %v", p, err)
	}
	// nothing wrong: nothing published
	if err := PublishFull(file, term, now, ClockReport{Mode: ClockOK}, TimeSources{State: TimeSourcesOK}); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.TimeSources != nil {
		t.Errorf("%+v %v", p, err)
	}
	// and both the clock and the time sources can be there
	if err := PublishFull(file, term, now, ClockReport{Mode: ClockRollback, Behind: 3 * 24 * time.Hour}, TimeSources{State: TimeSourcesMissing}); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPublished(file, now); err != nil || p.Clock == nil || p.TimeSources == nil || p.TimeSources.State != TimeSourcesMissing {
		t.Errorf("%+v %v", p, err)
	}
	at := now.Format(time.RFC3339)
	head := `{"state":"active","edition":"business","max_sessions":5,"checked":"` + at + `","time_sources":`
	for name, body := range map[string]string{
		"an unknown state":            head + `{"state":"fine"}}`,
		"an ok state":                 head + `{"state":"ok"}}`,
		"an empty state":              head + `{"state":""}}`,
		"a directive that is not one": head + `{"state":"unexpected","offending":["evil"]}}`,
		"an escape in a name":         head + `{"state":"unexpected","offending":["server\u001b[2J"]}}`,
		"nine names":                  head + `{"state":"unexpected","offending":["server","pool","peer","refclock","sourcedir","confdir","include","local","server"]}}`,
		"names without the state":     head + `{"state":"missing","offending":["server"]}}`,
		"an unknown field":            head + `{"state":"missing","x":1}}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
}

// Time sources are not believed for a license the clock decides nothing of, or with a directive named twice (each rule is the only one that rejects its row).
func TestThePublishedTimeSourcesAreHeldToTheLicenseAndToUniqueNames(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	at := now.Format(time.RFC3339)
	until := now.Add(100 * 24 * time.Hour).Format(time.RFC3339)
	for name, body := range map[string]string{
		"free":              `{"state":"free","edition":"community","max_sessions":5,"checked":"` + at + `","time_sources":{"state":"missing"}}`,
		"support ended":     `{"state":"support_ended","edition":"psap","max_sessions":0,"unlimited":true,"updates_until":"` + until + `","checked":"` + at + `","time_sources":{"state":"missing"}}`,
		"build not covered": `{"state":"build_not_covered","edition":"community","max_sessions":5,"updates_until":"` + until + `","checked":"` + at + `","time_sources":{"state":"not_checked"}}`,
		"a name twice":      `{"state":"active","edition":"business","max_sessions":5,"checked":"` + at + `","time_sources":{"state":"unexpected","offending":["server","server"]}}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
	// the same shapes with what the rules ask for are believed
	for name, body := range map[string]string{
		"two different names":     `{"state":"active","edition":"business","max_sessions":5,"checked":"` + at + `","time_sources":{"state":"unexpected","offending":["server","pool"]}}`,
		"a term license in grace": `{"state":"grace","edition":"business","max_sessions":5,"expires":"2026-05-01T00:00:00Z","grace_ends":"2027-01-01T00:00:00Z","checked":"` + at + `","time_sources":{"state":"missing"}}`,
		"a locked term license":   `{"state":"clock_locked","edition":"community","max_sessions":5,"checked":"` + at + `","clock":{"mode":"locked"},"time_sources":{"state":"missing"}}`,
	} {
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
		if _, err := ReadPublished(file, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A bad key is an error the program reports, not a panic.
func TestABadVendorKeyIsAnErrorNotAPanic(t *testing.T) {
	good := strings.Repeat("ab", ed25519.PublicKeySize)
	if _, err := parseVendorKey(good + "\n"); err != nil {
		t.Errorf("a good key: %v", err)
	}
	for _, bad := range []string{"", "zz", good[2:], good + "ab", "not hex at all"} {
		if k, err := parseVendorKey(bad); err == nil || k != nil {
			t.Errorf("%q gave a key", bad)
		}
	}
}
