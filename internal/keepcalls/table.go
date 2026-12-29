// SPDX-License-Identifier: AGPL-3.0-only

// Package keepcalls keeps the signalling of the calls that are up over a restart of the signalling service (docs/KEEP-CALLS.md). Kamailio's dialog module writes its
// calls when it ends and reads them when it starts; what is written is never read back as it is: Restore checks it, makes the other tables of a call from
// it and writes what Kamailio reads. After a kill, which writes nothing, a copy that was made while the service ran takes its place.
package keepcalls

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// table is a table of Kamailio's text database (db_text): a line that names the columns, then one line a row, the fields parted by ':'.
type table struct {
	cols []string // the names
	rows [][]string
	// cut says that the file did not end with the end of a line: its writer was stopped, and the last row is left out
	cut bool
	// bad is the number of rows that had another number of fields than there are columns
	bad int
}

var errNoTable = errors.New("not a table of the text database")

// parseTable reads a table. A row that is not whole is left out and counted; only a file that does not begin with the line of the columns is an error.
func parseTable(b []byte) (table, error) {
	var t table
	head, rest, ok := bytes.Cut(b, []byte("\n"))
	if !ok || len(head) > 4096 {
		return t, errNoTable
	}
	for _, c := range strings.Fields(string(head)) {
		name, typ, ok := strings.Cut(c, "(")
		if !ok || name == "" || !strings.HasSuffix(typ, ")") {
			return t, errNoTable
		}
		t.cols = append(t.cols, name)
	}
	if len(t.cols) == 0 {
		return t, errNoTable
	}
	if n := bytes.LastIndexByte(rest, '\n'); n != len(rest)-1 {
		t.cut, rest = true, rest[:n+1]
	}
	for len(rest) > 0 {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		if len(line) == 0 {
			continue
		}
		f, ok := splitRow(line)
		if !ok || len(f) != len(t.cols) {
			t.bad++
			continue
		}
		t.rows = append(t.rows, f)
	}
	return t, nil
}

// splitRow takes a row apart, and the module's escapes out of its fields.
func splitRow(line []byte) ([]string, bool) {
	var out []string
	f := make([]byte, 0, len(line))
	for i := 0; i < len(line); i++ {
		switch c := line[i]; c {
		case ':':
			out = append(out, string(f))
			f = f[:0]
		case '\\':
			i++
			if i == len(line) {
				return nil, false
			}
			switch line[i] {
			case 'n':
				f = append(f, '\n')
			case 'r':
				f = append(f, '\r')
			case 't':
				f = append(f, '\t')
			case '0':
				f = append(f, 0)
			case '\\', ':':
				f = append(f, line[i])
			default:
				return nil, false
			}
		default:
			f = append(f, c)
		}
	}
	return append(out, string(f)), true
}

// index says where the columns named are; an error when one is missing.
func (t table) index(names ...string) ([]int, error) {
	out := make([]int, len(names))
	for i, n := range names {
		out[i] = -1
		for j, c := range t.cols {
			if c == n {
				out[i] = j
			}
		}
		if out[i] < 0 {
			return nil, fmt.Errorf("the column %s is missing", n)
		}
	}
	return out, nil
}

// null is a field that has no value at all. Anything else is a value: the empty string is written as the module's escape for a zero byte, where its
// readers end a string, because the module takes an empty field for "no value" and the dialog module then leaves the variable out.
const null = "\x00null"

// escaper writes a value so that the module reads it back as it was.
var escaper = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", "\t", "\\t", ":", "\\:", "\x00", "\\0")

// tableWriter makes a table: the header, then rows whose first column is the row's number.
type tableWriter struct {
	b bytes.Buffer
	n int
}

func newTable(header string) *tableWriter {
	w := &tableWriter{}
	w.b.WriteString(header + "\n")
	return w
}

func (w *tableWriter) row(fields ...any) {
	w.n++
	w.b.WriteString(strconv.Itoa(w.n))
	for _, f := range fields {
		w.b.WriteByte(':')
		switch v := f.(type) {
		case int:
			w.b.WriteString(strconv.Itoa(v))
		case int64:
			w.b.WriteString(strconv.FormatInt(v, 10))
		case string:
			switch v {
			case null:
			case "":
				w.b.WriteString("\\0")
			default:
				_, _ = escaper.WriteString(&w.b, v)
			}
		}
	}
	w.b.WriteByte('\n')
}
