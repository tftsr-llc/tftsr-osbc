// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"encoding/json"
	"io"
	"os"
	"syscall"
)

// DefaultQuiesceRecord is the record of the maintenance helper (internal/maint): root's, written when an operator quiesces this node.
const DefaultQuiesceRecord = "/var/lib/osbc-maint/state.json"

const maxQuiesceRecord = 4096

// QuiesceRecord reads whether the node is quiesced, from the helper's record: a plain file of the given owner that others cannot write (a link is not followed),
// small, whose "code" is a SIP answer. Anything else (no file, a damaged one, another owner) says "not quiesced": a record that cannot be believed must never
// keep a node from taking over, because a node that will not take over is the costlier mistake.
func QuiesceRecord(path string, owner int) func() bool {
	return func() bool {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the helper's record, checked below
		if err != nil {
			return false
		}
		defer func() { _ = f.Close() }()
		fi, err := f.Stat()
		if err != nil {
			return false
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != owner || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxQuiesceRecord {
			return false
		}
		b, err := io.ReadAll(io.LimitReader(f, maxQuiesceRecord+1))
		if err != nil || len(b) > maxQuiesceRecord {
			return false
		}
		var rec struct {
			Code int `json:"code"`
		}
		if json.Unmarshal(b, &rec) != nil {
			return false
		}
		return rec.Code >= 100 && rec.Code <= 699
	}
}
