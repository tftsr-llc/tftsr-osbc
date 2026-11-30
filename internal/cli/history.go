// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"
)

// History is the list of commands typed at the prompt, kept in memory and (with a path) in a private file, so that the up arrow finds
// yesterday's commands. A line is kept only if it is plain text a person typed: no control or invisible character, valid UTF-8, at most
// maxHistoryLine bytes. A line that starts with a space is not kept (the habit that says "do not remember this"), nor is an empty one or a
// repeat of the last. Nor is a line that may hold a secret (sensitive). The file is the user's own: mode 0600 in a directory that others cannot
// write, never a link, and a file that others can read is refused, because a command line can hold a path or a name that is nobody else's
// business. The file and its directory are checked again at every write.
type History struct {
	path   string
	max    int
	items  []string
	lines  int  // lines in the file, to know when it has grown to twice what is kept
	needNL bool // the file does not end with a line break (a crash in the middle of a write): the next line starts on a new one
}

const (
	// maxHistoryFile bounds what is read of the file: the end of a bigger one is the history.
	maxHistoryFile = 4 << 20
	// maxHistoryLine bounds a line kept: a line the editor accepts can be 64 KiB, which a thousand of would be 64 MB.
	maxHistoryLine = 4096
)

// DefaultHistoryFile is where the history of this user lives (osbc-cli/history in the user's configuration directory: ~/.config on Linux,
// ~/Library/Application Support on macOS), or "" when that directory is not known.
func DefaultHistoryFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "osbc-cli", "history")
}

// secretWords are words that make a line of a command that sets a value one that may hold a secret. This is a best-effort list, not a promise:
// the sure way to keep a line out of the history is to start it with a space.
var secretWords = regexp.MustCompile(`(?i)(pass|pwd|\bpin\b|secret|token|key|psk|credential|private|auth)`)

// sensitive says whether a line may hold a secret and is therefore never kept: the commands that ask for a password (a password pasted after
// them lands on the command line), and a line that sets a value whose name says it is a secret. Commands may be shortened, so a first word
// that could be the start of one of them counts. A leading space keeps any other line out too.
func sensitive(line string) bool {
	w := strings.Fields(strings.ToLower(line))
	if len(w) == 0 {
		return false
	}
	starts := func(word, typed string) bool { return strings.HasPrefix(word, typed) }
	switch {
	case starts("login", w[0]), starts("password", w[0]):
		return true
	case len(w) > 1 && starts("user", w[0]) && (starts("create", w[1]) || starts("reset", w[1])):
		return true
	case w[0] == "show" || w[0] == "token" || w[0] == "help":
		return false
	}
	return secretWords.MatchString(line)
}

// LoadHistory reads the history at path, keeping the last max lines. No file is an empty history; an empty path is a history that lives in
// memory only. A file or a directory that cannot be trusted (a link, not a regular file, readable by others, another user's, a directory that
// others can write) is an error.
func LoadHistory(path string, max int) (*History, error) {
	h := &History{path: path, max: max}
	if h.max < 1 {
		h.max = 1
	}
	if path == "" {
		return h, nil
	}
	if err := checkHistoryDir(filepath.Dir(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the user's own path
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the history file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := checkHistoryFile(f, path)
	if err != nil {
		return nil, err
	}
	trimmed := false
	if fi.Size() > maxHistoryFile {
		if _, err := f.Seek(fi.Size()-maxHistoryFile, io.SeekStart); err != nil {
			return nil, err
		}
		trimmed = true
	}
	b, err := io.ReadAll(io.LimitReader(f, maxHistoryFile+1))
	if err != nil || len(b) > maxHistoryFile {
		return nil, errors.New("the history file cannot be read")
	}
	if trimmed { // the start of the first line is gone
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	h.needNL = len(b) > 0 && b[len(b)-1] != '\n'
	for _, l := range bytes.Split(b, []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		h.lines++
		if s := string(l); keepable(s) && !sensitive(s) {
			h.items = append(h.items, s)
		}
	}
	if len(h.items) > h.max {
		h.items = append([]string(nil), h.items[len(h.items)-h.max:]...)
	}
	return h, nil
}

// checkHistoryDir refuses a directory that is a link, not a directory, another user's, or writable by group or others.
func checkHistoryDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be a directory of yours that others cannot write", dir)
	}
	return nil
}

// checkHistoryFile refuses a file that is not a regular file of the user's own that others cannot read.
func checkHistoryFile(f *os.File, path string) (os.FileInfo, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s must be a regular file of yours that others cannot read (mode 0600)", path)
	}
	return fi, nil
}

// keepable says whether a line may be in the history: valid UTF-8 text without control or invisible characters.
func keepable(l string) bool {
	if l == "" || len(l) > maxHistoryLine || !utf8.ValidString(l) || safe(l) != l {
		return false
	}
	for _, r := range l { // what the editor would not have let the user type is not drawn when recalled
		if !typable(r) {
			return false
		}
	}
	return true
}

// Items are the lines kept, oldest first.
func (h *History) Items() []string { return append([]string(nil), h.items...) }

// Add keeps a line the user entered. A line that is not kept is not an error; a file that cannot be written is, and the line is then still in
// memory.
func (h *History) Add(line string) error {
	line = strings.TrimRight(line, " ")
	if line == "" || strings.HasPrefix(line, " ") || !keepable(line) || sensitive(line) {
		return nil
	}
	if n := len(h.items); n > 0 && h.items[n-1] == line {
		return nil
	}
	h.items = append(h.items, line)
	if len(h.items) > h.max {
		h.items = append([]string(nil), h.items[len(h.items)-h.max:]...)
	}
	if h.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return err
	}
	if err := checkHistoryDir(filepath.Dir(h.path)); err != nil {
		return err
	}
	if h.lines+1 > 2*h.max {
		return h.rewrite()
	}
	f, err := os.OpenFile(h.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) //nolint:gosec // the user's own path
	if err != nil {
		return err
	}
	if _, err := checkHistoryFile(f, h.path); err != nil {
		_ = f.Close()
		return err
	}
	text := line + "\n"
	if h.needNL {
		text = "\n" + text
	}
	_, werr := f.WriteString(text)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		h.lines++
		h.needNL = false
	}
	return werr
}

// rewrite replaces the file with the lines kept, through a new private file that is renamed over it.
func (h *History) rewrite() error {
	tmp, err := os.CreateTemp(filepath.Dir(h.path), ".history-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(strings.Join(h.items, "\n") + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, h.path); err != nil {
		return err
	}
	ok = true
	h.lines = len(h.items)
	h.needNL = false
	return nil
}
