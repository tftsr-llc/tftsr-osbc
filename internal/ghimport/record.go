// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	contribBegin = "<!-- contributors:begin -->"
	contribEnd   = "<!-- contributors:end -->"
	contribNone  = "*No outside contributors yet.*"
)

var monthRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}$`)

// UpdateLedger returns the ledger text with the entry recorded: an existing line for the same numeric id is replaced in place (a second
// line for an id would make the ledger unreadable), otherwise the line is appended. The ledger must parse before and after, and every
// field is validated by FormatLedgerLine.
func UpdateLedger(text string, e LedgerEntry, date, prURL string) (string, error) {
	if _, err := ParseLedger(strings.NewReader(text)); err != nil {
		return "", fmt.Errorf("the ledger does not parse, so it is not edited: %w", err)
	}
	line, err := FormatLedgerLine(e, date, prURL)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	replaced := false
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if f := strings.Fields(t); len(f) > 0 {
			if id, err := strconv.ParseInt(f[0], 10, 64); err == nil && id == e.ID {
				lines[i] = line
				replaced = true
			}
		}
	}
	if !replaced {
		lines = append(lines, line)
	}
	out := strings.Join(lines, "\n") + "\n"
	if _, err := ParseLedger(strings.NewReader(out)); err != nil {
		return "", fmt.Errorf("the edited ledger does not parse (this is a bug): %w", err)
	}
	return out, nil
}

// UpdateContributors adds "- [@login](https://github.com/login): first contribution YYYY-MM" between the markers of CONTRIBUTORS.md, once
// (a handle already listed, in any case, is left alone), after the entries already there, and removes the "no contributors yet" placeholder.
func UpdateContributors(md, login, month string) (string, error) {
	if !loginRe.MatchString(login) {
		return "", fmt.Errorf("%q is not a GitHub login", login)
	}
	if !monthRe.MatchString(month) {
		return "", errors.New("the month must be YYYY-MM")
	}
	if strings.Count(md, contribBegin) != 1 || strings.Count(md, contribEnd) != 1 {
		return "", errors.New("CONTRIBUTORS.md must contain the contributor markers exactly once")
	}
	i, j := strings.Index(md, contribBegin), strings.Index(md, contribEnd)
	if i > j {
		return "", errors.New("the contributor markers are in the wrong order")
	}
	block := md[i+len(contribBegin) : j]
	if strings.Contains(strings.ToLower(block), "[@"+strings.ToLower(login)+"]") {
		return md, nil
	}
	var kept []string
	for _, l := range strings.Split(block, "\n") {
		if t := strings.TrimSpace(l); t != "" && t != contribNone {
			kept = append(kept, t)
		}
	}
	kept = append(kept, fmt.Sprintf("- [@%s](https://github.com/%s): first contribution %s", login, login, month))
	return md[:i+len(contribBegin)] + "\n" + strings.Join(kept, "\n") + "\n" + md[j:], nil
}
