// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"io"
	"net/http"
	"strconv"
	"time"
)

// Stream is a response of a file: it is copied as it is read, whatever its size.
type Stream struct {
	ContentType string
	Filename    string
	Size        int64
	Body        io.ReadCloser
}

const (
	streamPiece = 256 << 10
	// streamRate is bytes a second: a large file must not take the network of the calls. slowestRate is for one that takes its time: others wait for it.
	streamRate  = 10 << 20
	slowestRate = 64 << 10
)

// streamCheck is how often the right to a file is looked at again while it goes out.
var streamCheck = 3 * time.Second

// send writes the file, as long as allowed says so. Each piece has a time of its own to be taken, so that a slow line can take a large file, and one that stands still cannot hold it for ever.
func (st Stream) send(w http.ResponseWriter, allowed func() bool) {
	w.Header().Set("Content-Type", st.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size, 10))
	if safeFilename.MatchString(st.Filename) {
		w.Header().Set("Content-Disposition", `attachment; filename="`+st.Filename+`"`)
	}
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	start := time.Now()
	checked := start
	end := start.Add(writeTimeout + time.Duration(st.Size)*time.Second/slowestRate)
	for sent := int64(0); ; {
		if allowed != nil && time.Since(checked) >= streamCheck {
			if !allowed() {
				return // the length says that something is missing
			}
			checked = time.Now()
		}
		next := time.Now().Add(writeTimeout)
		if next.After(end) {
			next = end
		}
		_ = rc.SetWriteDeadline(next)
		n, err := io.CopyN(w, st.Body, streamPiece)
		if err != nil {
			return // the end; or the reader is gone, and the length says that something is missing
		}
		sent += n
		time.Sleep(time.Until(start.Add(time.Duration(sent) * time.Second / streamRate)))
	}
}
