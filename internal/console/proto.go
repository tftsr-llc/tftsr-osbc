// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
)

// Socket is where the root helper is reached. systemd makes it, and starts one helper for each connection.
const Socket = "/run/osbc-console/helper.sock"

// The login program and the forms in which sshd starts it.
const (
	Program = "/usr/sbin/osbc-console"
	// ArgKey and ArgInstaller come from /etc/osbc-console/authorized_keys, which only root writes. The fingerprint of the key follows them.
	ArgKey       = "-key"
	ArgInstaller = "-osbcadmin"
	// ArgCheck is for the lockdown of a system on which osbcadmin has no key: it asks whether the console answers, and gives no login.
	ArgCheck = "-check"
)

// Bounds of a request.
const (
	MaxPaste   = configdoc.MaxBytes
	MaxSecret  = 1024
	maxRequest = 2*MaxPaste + 1<<20 // a document with every character escaped once, and the rest
)

// Request is what the login program sends, once for each connection.
type Request struct {
	Words []string `json:"words"`
	// Key is the fingerprint of the SSH key: of osbcadmin when Installer is set, otherwise of a user of the web interface. At the screen of the SBC there is none.
	Key       string `json:"key,omitempty"`
	Installer bool   `json:"osbcadmin,omitempty"`
	Source    string `json:"source"`
	// Confirmed says that the operator answered the warning with yes.
	Confirmed bool   `json:"confirmed,omitempty"`
	Secret    string `json:"secret,omitempty"`
	// Phrase is what was typed to allow a command that cuts live audio, asked when its line ends in the word anyway.
	Phrase string `json:"phrase,omitempty"`
	Paste  string `json:"paste,omitempty"`
	// Who asks only who this is, and runs nothing.
	Who bool `json:"who,omitempty"`
	// Check asks only for an answer: it is no login.
	Check bool `json:"check,omitempty"`
	// Refused is a line that the login program refused, for the audit log. It is never read as a command.
	Refused bool `json:"refused,omitempty"`
}

// Reply is one line of the answer: text, or the end.
type Reply struct {
	Text string `json:"text,omitempty"`
	End  bool   `json:"end,omitempty"`
	Code int    `json:"code,omitempty"`
	// Name and Role answer Who.
	Name string `json:"name,omitempty"`
	Role string `json:"role,omitempty"`
	Test bool   `json:"test,omitempty"`
}

// ReadRequest reads the one request of a connection.
func ReadRequest(r io.Reader) (Request, error) {
	var q Request
	lr := &io.LimitedReader{R: r, N: maxRequest}
	d := json.NewDecoder(lr)
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return Request{}, errors.New("the request is not one of the console")
	}
	if len(q.Words) > maxWords || len(q.Key) > 100 || len(q.Source) > 200 || len(q.Secret) > MaxSecret || len(q.Phrase) > MaxSecret || len(q.Paste) > MaxPaste {
		return Request{}, errors.New("the request is too large")
	}
	return q, nil
}

// Clean makes a text safe for a terminal, whoever wrote it: a log line, a banner from the far end, a file name. Only printable characters, spaces and line ends stay.
func Clean(s string) string {
	safe := true
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' && s[i] != '\n' || s[i] > '~' {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r == '\n':
			b.WriteRune(r)
		case r == '\r':
		case r == utf8.RuneError || !unicode.IsPrint(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// CleanLine is Clean for a text that must stay on one line, cut to at most limit bytes.
func CleanLine(s string, limit int) string {
	if len(s) > 4*limit {
		s = s[:4*limit]
	}
	s = strings.TrimSpace(strings.ReplaceAll(Clean(s), "\n", " "))
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "") + "..."
	}
	return s
}
