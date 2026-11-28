// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// MaxLedgerLines bounds the file the tool reads.
const (
	MaxLedgerLines = 20000
	maxLedgerBytes = 4 << 20
)

var (
	loginRe   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	dateRe    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	urlRe     = regexp.MustCompile(`^https://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+$`)
)

// ParseLedger reads the signatory ledger: one person per line, "id login kind version date pr", fields separated by
// white space; blank lines and lines starting with # are ignored. The id is the numeric GitHub user id (the login is
// informational only: a login can be renamed and claimed by someone else). No e-mail addresses are kept. A duplicate
// id, a malformed field or an oversized file is an error.
func ParseLedger(r io.Reader) (Ledger, error) {
	out := Ledger{}
	lr := &io.LimitedReader{R: r, N: maxLedgerBytes + 1}
	sc := bufio.NewScanner(lr)
	n := 0
	for sc.Scan() {
		n++
		if n > MaxLedgerLines {
			return nil, fmt.Errorf("the ledger has more than %d lines", MaxLedgerLines)
		}
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 6 {
			return nil, fmt.Errorf("ledger line %d: want 6 fields (id login kind version date pr), got %d", n, len(f))
		}
		id, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("ledger line %d: the id must be a positive number", n)
		}
		if !loginRe.MatchString(f[1]) {
			return nil, fmt.Errorf("ledger line %d: not a GitHub login (e-mail addresses are not kept here)", n)
		}
		if f[2] != "individual" && f[2] != "corporate" {
			return nil, fmt.Errorf("ledger line %d: kind must be individual or corporate", n)
		}
		if !versionRe.MatchString(f[3]) {
			return nil, fmt.Errorf("ledger line %d: malformed version", n)
		}
		if !dateRe.MatchString(f[4]) {
			return nil, fmt.Errorf("ledger line %d: the date must be YYYY-MM-DD", n)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("ledger line %d: duplicate id %d", n, id)
		}
		out[id] = LedgerEntry{ID: id, Login: f[1], Kind: f[2], Version: f[3]}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("the ledger is larger than %d bytes", maxLedgerBytes)
	}
	return out, nil
}

// FormatLedgerLine is the line to append for a signatory; pr is the pull request's URL as evidence ("" or "-" when there is none).
// Every field is validated with the same rules ParseLedger applies, so a line it returns can always be read back.
func FormatLedgerLine(e LedgerEntry, date, pr string) (string, error) {
	if pr == "" {
		pr = "-"
	}
	switch {
	case e.ID <= 0:
		return "", fmt.Errorf("the id must be positive")
	case !loginRe.MatchString(e.Login):
		return "", fmt.Errorf("%q is not a GitHub login", e.Login)
	case e.Kind != "individual" && e.Kind != "corporate":
		return "", fmt.Errorf("kind must be individual or corporate")
	case !versionRe.MatchString(e.Version):
		return "", fmt.Errorf("malformed version")
	case !dateRe.MatchString(date):
		return "", fmt.Errorf("the date must be YYYY-MM-DD")
	case pr != "-" && !urlRe.MatchString(pr):
		return "", fmt.Errorf("the evidence must be an https URL without spaces")
	}
	return fmt.Sprintf("%d %s %s %s %s %s", e.ID, e.Login, e.Kind, e.Version, date, pr), nil
}
