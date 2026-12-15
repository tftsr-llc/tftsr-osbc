// SPDX-License-Identifier: AGPL-3.0-only

// Package msrp is the wire format and the relay of MSRP (RFC 4975), the protocol that carries text-to-911 sessions and RCS messages between two
// session endpoints. The SBC ends the caller's session and opens its own toward the trunk, so neither side learns the other's address.
//
// Everything read from a peer is untrusted: a frame is read with a limit on every line, on the number of headers and on the body, a body is
// found by its end line and never by a length the sender states, and nothing is written that could end a frame early (a line break in a header
// value, a body that holds its own end line).
package msrp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ErrTooLarge is returned when a frame goes over a limit.
var ErrTooLarge = errors.New("msrp: frame over a limit")

// ErrMalformed is returned for bytes that are not an MSRP frame.
var ErrMalformed = errors.New("msrp: malformed frame")

// Limits bound what ReadFrame accepts.
type Limits struct {
	MaxLine    int // one line, start line and headers, without the line break
	MaxHeaders int
	MaxBody    int // the data of one frame (a message can be sent as many frames)
}

// DefaultLimits are the limits the relay uses unless told otherwise.
var DefaultLimits = Limits{MaxLine: 2048, MaxHeaders: 32, MaxBody: 65536}

const (
	dashes  = "-------"
	maxTID  = 32
	crlf    = "\r\n"
	flagEnd = '$'
)

// Header is one header line.
type Header struct{ Name, Value string }

// Frame is one MSRP request or response.
type Frame struct {
	TID     string // the transaction identifier
	Method  string // SEND, REPORT, ... for a request, empty for a response
	Status  int    // 100 to 999 for a response, 0 for a request
	Comment string // the text after the status of a response
	Headers []Header
	Body    []byte
	// Flag ends the frame: '$' the message is complete, '+' more chunks follow, '#' the sender cancels the message.
	Flag byte
}

// Get is the first value of a header, or "".
func (f *Frame) Get(name string) string {
	for _, h := range f.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Values is every value of a header, in order.
func (f *Frame) Values(name string) []string {
	var out []string
	for _, h := range f.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

// Set makes the header have exactly one value, in the place of the first one it had.
func (f *Frame) Set(name, value string) {
	kept := f.Headers[:0:0]
	done := false
	for _, h := range f.Headers {
		if strings.EqualFold(h.Name, name) {
			if !done {
				kept = append(kept, Header{Name: h.Name, Value: value})
				done = true
			}
			continue
		}
		kept = append(kept, h)
	}
	if !done {
		kept = append(kept, Header{Name: name, Value: value})
	}
	f.Headers = kept
}

// IsRequest tells a request from a response.
func (f *Frame) IsRequest() bool { return f.Method != "" }

func identChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '+' || c == '%' || c == '='
}

func validTID(s string) bool {
	if s == "" || len(s) > maxTID {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !identChar(s[i]) {
			return false
		}
	}
	return true
}

func tokenChar(c byte) bool {
	return c > ' ' && c < 0x7f && !strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c))
}

func validName(s string) bool {
	if s == "" || s[0] == '-' { // a name that starts with a dash could be read as an end line
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tokenChar(s[i]) {
			return false
		}
	}
	return true
}

// validText is a header value or a comment: no control character but a tab.
func validText(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < ' ' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

func validMethod(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// readLine reads up to a CR LF. A clean end before any byte is io.EOF; a line cut short is io.ErrUnexpectedEOF.
func readLine(r *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		if c == '\n' {
			if len(buf) == 0 || buf[len(buf)-1] != '\r' {
				return "", fmt.Errorf("%w: a line break without a carriage return", ErrMalformed)
			}
			return string(buf[:len(buf)-1]), nil
		}
		if len(buf) >= max+1 {
			return "", fmt.Errorf("%w: a line over %d bytes", ErrTooLarge, max)
		}
		buf = append(buf, c)
	}
}

func cut(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// ReadFrame reads one frame. At a clean end of input it returns io.EOF.
func ReadFrame(r *bufio.Reader, lim Limits) (*Frame, error) {
	line, err := readLine(r, lim.MaxLine)
	if err != nil {
		return nil, err
	}
	f := &Frame{}
	parts := strings.SplitN(line, " ", 4)
	if len(parts) < 3 || parts[0] != "MSRP" || !validTID(parts[1]) {
		return nil, fmt.Errorf("%w: start line", ErrMalformed)
	}
	f.TID = parts[1]
	if len(parts[2]) == 3 && parts[2][0] >= '0' && parts[2][0] <= '9' {
		n, err := strconv.Atoi(parts[2])
		if err != nil || n < 100 {
			return nil, fmt.Errorf("%w: status", ErrMalformed)
		}
		f.Status = n
		if len(parts) == 4 {
			f.Comment = parts[3]
			if !validText(f.Comment) {
				return nil, fmt.Errorf("%w: comment", ErrMalformed)
			}
		}
	} else {
		if len(parts) != 3 || !validMethod(parts[2]) {
			return nil, fmt.Errorf("%w: method", ErrMalformed)
		}
		f.Method = parts[2]
	}
	end := dashes + f.TID
	hasBlank := false
	for {
		line, err = readLine(r, lim.MaxLine)
		if err != nil {
			return nil, cut(err)
		}
		if strings.HasPrefix(line, dashes) {
			if len(line) != len(end)+1 || line[:len(end)] != end {
				return nil, fmt.Errorf("%w: end line", ErrMalformed)
			}
			f.Flag = line[len(end)]
			break
		}
		if line == "" {
			hasBlank = true
			break
		}
		if len(f.Headers) >= lim.MaxHeaders {
			return nil, fmt.Errorf("%w: more than %d headers", ErrTooLarge, lim.MaxHeaders)
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !validName(name) || !validText(value) {
			return nil, fmt.Errorf("%w: header", ErrMalformed)
		}
		f.Headers = append(f.Headers, Header{Name: name, Value: strings.Trim(value, " \t")})
	}
	if hasBlank {
		if err := readBody(r, f, lim); err != nil {
			return nil, err
		}
	}
	switch f.Flag {
	case '$', '+', '#':
	default:
		return nil, fmt.Errorf("%w: continuation flag", ErrMalformed)
	}
	if len(f.Body) > 0 && f.Get("Content-Type") == "" {
		return nil, fmt.Errorf("%w: a body with no Content-Type", ErrMalformed)
	}
	return f, nil
}

// readBody reads the data up to CR LF, the dashes and the transaction id, then the flag and the line break.
func readBody(r *bufio.Reader, f *Frame, lim Limits) error {
	delim := []byte(crlf + dashes + f.TID)
	var buf []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			return cut(err)
		}
		buf = append(buf, c)
		if bytes.HasSuffix(buf, delim) {
			break
		}
		if len(buf) > lim.MaxBody+len(delim) {
			return fmt.Errorf("%w: a body over %d bytes", ErrTooLarge, lim.MaxBody)
		}
	}
	f.Body = buf[:len(buf)-len(delim)]
	if len(f.Body) > lim.MaxBody {
		return fmt.Errorf("%w: a body over %d bytes", ErrTooLarge, lim.MaxBody)
	}
	flag, err := r.ReadByte()
	if err != nil {
		return cut(err)
	}
	f.Flag = flag
	for _, want := range []byte(crlf) {
		c, err := r.ReadByte()
		if err != nil {
			return cut(err)
		}
		if c != want {
			return fmt.Errorf("%w: the end line is not closed by a line break", ErrMalformed)
		}
	}
	if len(f.Body) == 0 {
		f.Body = nil
	}
	return nil
}

// WriteTo writes the frame. It refuses one that could not be read back as it is.
func (f *Frame) WriteTo(w io.Writer) (int64, error) {
	if !validTID(f.TID) {
		return 0, fmt.Errorf("%w: transaction id", ErrMalformed)
	}
	var b bytes.Buffer
	b.WriteString("MSRP " + f.TID)
	switch {
	case f.Method != "" && f.Status == 0:
		if !validMethod(f.Method) {
			return 0, fmt.Errorf("%w: method", ErrMalformed)
		}
		b.WriteString(" " + f.Method)
	case f.Method == "" && f.Status >= 100 && f.Status <= 999:
		b.WriteString(" " + strconv.Itoa(f.Status))
		if f.Comment != "" {
			if !validText(f.Comment) {
				return 0, fmt.Errorf("%w: comment", ErrMalformed)
			}
			b.WriteString(" " + f.Comment)
		}
	default:
		return 0, fmt.Errorf("%w: neither a request nor a response", ErrMalformed)
	}
	b.WriteString(crlf)
	hasType := false
	for _, h := range f.Headers {
		if !validName(h.Name) || !validText(h.Value) {
			return 0, fmt.Errorf("%w: header", ErrMalformed)
		}
		if strings.EqualFold(h.Name, "Content-Type") {
			hasType = true
		}
		b.WriteString(h.Name + ": " + h.Value + crlf)
	}
	switch f.Flag {
	case '$', '+', '#':
	default:
		return 0, fmt.Errorf("%w: continuation flag", ErrMalformed)
	}
	end := dashes + f.TID + string(f.Flag) + crlf
	if len(f.Body) > 0 {
		if !hasType {
			return 0, fmt.Errorf("%w: a body with no Content-Type", ErrMalformed)
		}
		if bytes.Contains(f.Body, []byte(crlf+dashes+f.TID)) {
			return 0, fmt.Errorf("%w: the body holds the end line", ErrMalformed)
		}
		b.WriteString(crlf)
		b.Write(f.Body)
		b.WriteString(crlf)
	}
	b.WriteString(end)
	n, err := w.Write(b.Bytes())
	return int64(n), err
}
