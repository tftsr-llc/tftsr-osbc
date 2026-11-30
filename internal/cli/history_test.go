// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func histFile(t *testing.T) string { return filepath.Join(t.TempDir(), "osbc-cli", "history") }

func TestHistoryKeepsLinesInOrderAndSkipsWhatShouldNotBeKept(t *testing.T) {
	h, err := LoadHistory(histFile(t), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"show status", "", "   ", " show whoami", "show status", "show config running", "show status"} {
		if err := h.Add(l); err != nil {
			t.Fatal(err)
		}
	}
	// empty lines, lines that start with a space (the habit that says "do not remember this") and a repeat of the last line are not kept
	want := []string{"show status", "show config running", "show status"}
	if got := h.Items(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"a\x1b[2Jb", "tab\there", "nul\x00", "bell\a", "a\u202eb", "zero\u200bwidth", "bad\xffutf8", "new\nline", "carriage\rreturn"} {
		if err := h.Add(bad); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.Items()) != 3 {
		t.Errorf("a line with a control or invisible character was kept: %q", h.Items())
	}
	if err := h.Add(strings.Repeat("a", maxLine+1)); err != nil || len(h.Items()) != 3 {
		t.Errorf("an over-long line was kept: %v", err)
	}
}

func TestHistoryIsKeptInAPrivateFileAndComesBack(t *testing.T) {
	path := histFile(t)
	h, err := LoadHistory(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"configure", "set listen.address 192.0.2.10", "commit"} {
		if err := h.Add(l); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("the file: %v %v", fi, err)
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("the directory: %v %v", di, err)
	}
	again, err := LoadHistory(path, 100)
	if err != nil || strings.Join(again.Items(), "|") != "configure|set listen.address 192.0.2.10|commit" {
		t.Errorf("%q %v", again.Items(), err)
	}
}

func TestHistoryIsBoundedInMemoryAndInTheFile(t *testing.T) {
	path := histFile(t)
	h, err := LoadHistory(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if err := h.Add(fmt.Sprintf("show status %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	items := h.Items()
	if len(items) != 5 || items[0] != "show status 35" || items[4] != "show status 39" {
		t.Errorf("%q", items)
	}
	b, _ := os.ReadFile(path) //nolint:gosec // test path
	if n := strings.Count(string(b), "\n"); n > 10 {
		t.Errorf("the file has %d lines for a history of 5", n)
	}
	again, _ := LoadHistory(path, 5)
	if got := again.Items(); len(got) != 5 || got[4] != "show status 39" {
		t.Errorf("%q", got)
	}
}

func TestHistoryRefusesAFileItCannotTrust(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("show status\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open")
	if err := os.WriteFile(open, []byte("show status\n"), 0o644); err != nil { //nolint:gosec // the test is of a file that others can read
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil { //nolint:gosec // as above
		t.Fatal(err)
	}
	for name, p := range map[string]string{"a link": link, "a file others can read": open, "a directory": dir} {
		if _, err := LoadHistory(p, 10); err == nil {
			t.Errorf("%s was used", name)
		}
	}
	if _, err := LoadHistory(good, 10); err != nil {
		t.Errorf("a private file: %v", err)
	}
}

func TestHistorySkipsHostileLinesOfAFileAndNeverReadsMoreThanItShould(t *testing.T) {
	path := histFile(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "show status\n\x1b[2Jevil\nbad\xffutf8\n" + strings.Repeat("a", maxLine+5) + "\nzero\u200bwidth\nshow whoami\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := LoadHistory(path, 100)
	if err != nil || strings.Join(h.Items(), "|") != "show status|show whoami" {
		t.Errorf("%q %v", h.Items(), err)
	}
}

func TestAHistoryWithNoPathKeepsOnlyInMemory(t *testing.T) {
	h, err := LoadHistory("", 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Add("show status"); err != nil || len(h.Items()) != 1 {
		t.Errorf("%v %q", err, h.Items())
	}
}

func TestHistoryDoesNotKeepWhatMayHoldASecret(t *testing.T) {
	path := histFile(t)
	h, _ := LoadHistory(path, 100)
	for _, l := range []string{
		"login admin", "login", "password", "user create bob admin", "user reset bob", "USER RESET bob", "login admin S3cretPw", "u r bob",
		"set security.shared_secret abc", "set tls_contexts[0].private_key_file /etc/osbc/tls/a.key", "append x {\"api_token\":\"abc\"}",
		"set listen.passphrase x", "set a.psk x", "set a.credential x",
		"show status", "set listen.address 192.0.2.10", "user role bob admin", "token create ci admin 24",
	} {
		if err := h.Add(l); err != nil {
			t.Fatal(err)
		}
	}
	want := "show status|set listen.address 192.0.2.10|user role bob admin|token create ci admin 24"
	if got := strings.Join(h.Items(), "|"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	b, _ := os.ReadFile(path) //nolint:gosec // test path
	for _, bad := range []string{"S3cret", "secret", "private_key", "passphrase", "login"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("%q was written to the file", bad)
		}
	}
}

func TestHistoryLinesAreShortAndAnOldHugeFileStillLoads(t *testing.T) {
	path := histFile(t)
	h, _ := LoadHistory(path, 10)
	if err := h.Add("set x " + strings.Repeat("a", maxHistoryLine)); err != nil || len(h.Items()) != 0 {
		t.Errorf("a very long line is not kept: %v %q", err, h.Items())
	}
	// a file much bigger than what is read: the end of it is the history
	big := strings.Repeat("set a "+strings.Repeat("b", 3000)+"\n", 2000) + "show status\nshow whoami\n"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := LoadHistory(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	got := again.Items()
	if len(got) != 3 || got[1] != "show status" || got[2] != "show whoami" {
		t.Errorf("%d lines, the last: %q", len(got), got)
	}
}

func TestHistoryAppendsToAFileWhoseLastLineWasNotFinished(t *testing.T) {
	path := histFile(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("show status"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := LoadHistory(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Add("show whoami"); err != nil {
		t.Fatal(err)
	}
	again, _ := LoadHistory(path, 10)
	if got := strings.Join(again.Items(), "|"); got != "show status|show whoami" {
		t.Errorf("%q", got)
	}
}

func TestHistoryChecksTheFileAndTheDirectoryAgainWhenItWrites(t *testing.T) {
	path := histFile(t)
	h, _ := LoadHistory(path, 10)
	if err := h.Add("show status"); err != nil {
		t.Fatal(err)
	}
	// somebody opens the file to others after it was loaded
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the test makes the file readable on purpose
		t.Fatal(err)
	}
	if err := h.Add("show whoami"); err == nil {
		t.Error("a line was written to a file that others can read")
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "whoami") { //nolint:gosec // test path
		t.Error("the line is in the file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	// a link put in its place
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := h.Add("show users"); err == nil {
		t.Error("a line was written through a link")
	}
	if b, _ := os.ReadFile(target); len(b) != 0 { //nolint:gosec // test path
		t.Error("the link's target was written")
	}
}

func TestHistoryRefusesADirectoryOthersCanWrite(t *testing.T) {
	path := histFile(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o770); err != nil { //nolint:gosec // the test makes the directory writable on purpose
		t.Fatal(err)
	}
	h, err := LoadHistory(path, 10)
	if err == nil {
		err = h.Add("show status")
	}
	if err == nil {
		t.Error("a history in a directory that the group can write was used")
	}
}

func TestHistoryChecksTheDirectoryAgainWhenItWrites(t *testing.T) {
	path := histFile(t)
	h, err := LoadHistory(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Add("show status"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o770); err != nil { //nolint:gosec // the test makes the directory writable on purpose
		t.Fatal(err)
	}
	if err := h.Add("show whoami"); err == nil {
		t.Error("a line was written to a directory that the group can write")
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "whoami") { //nolint:gosec // test path
		t.Error("the line is in the file")
	}
}

func TestHistoryKeepsOnlyWhatTheEditorCouldHaveTyped(t *testing.T) {
	h, _ := LoadHistory("", 10)
	for _, l := range []string{"a\u0301b", "日本語", "x\u00a0y", "x\ue000y", "emoji 😀", "show é ñ ü"} {
		_ = h.Add(l)
	}
	if got := strings.Join(h.Items(), "|"); got != "show é ñ ü" {
		t.Errorf("%q", got)
	}
}

func TestHistoryDoesNotKeepTheCommonNamesOfSecretsEither(t *testing.T) {
	h, _ := LoadHistory("", 10)
	for _, l := range []string{"set tls.pass x", "set x.pwd y", "set a.passwd z", "set sip.auth.pin 1234", "set sip.auth x", "set x.apikey y", "set x.PIN 1"} {
		_ = h.Add(l)
	}
	if len(h.Items()) != 0 {
		t.Errorf("%q", h.Items())
	}
	_ = h.Add("set listen.address 192.0.2.10")
	_ = h.Add("set trunks[0].port 5060")
	if len(h.Items()) != 2 {
		t.Errorf("ordinary settings are kept: %q", h.Items())
	}
}
