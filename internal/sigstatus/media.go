// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// MediaFile is where osbc-reaper, which asks the media relay every minute, publishes what it saw of the sources of media; the status carries it on.
var MediaFile = "/run/osbc-reaper/media.json"

// MaxMediaAge is how old that may be: three runs.
const MaxMediaAge = 3*time.Minute + 30*time.Second

// MediaInfo is what the watch over the sources of media saw (relay.WatchMedia).
type MediaInfo struct {
	Version    int               `json:"version"`
	Time       time.Time         `json:"time"`
	Incomplete bool              `json:"incomplete,omitempty"` // not every call was judged: the time ran out, or too many were in doubt
	Unexpected relay.MediaReport `json:"unexpected"`           // calls with media from more than one source, or from another than the side is held to
	Changed    relay.MediaReport `json:"changed"`              // calls whose far address changed and nothing was signalled
	// ChangedEmergency is the emergency calls of those; Changed names the others. Both have the total of all.
	ChangedEmergency relay.MediaReport `json:"changed_emergency"`
}

// PublishMedia writes the report as Publish writes the status.
func PublishMedia(path string, m MediaInfo) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// ReadMedia reads the report with the checks Read makes.
func ReadMedia(path string, now time.Time) (MediaInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the helper's file, checked below
	if err != nil {
		return MediaInfo{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return MediaInfo{}, err
	}
	const limit = 1 << 16
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > limit {
		return MediaInfo{}, errors.New("sigstatus: the report on the sources of media is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return MediaInfo{}, err
	}
	var m MediaInfo
	if err := json.Unmarshal(b, &m); err != nil {
		return MediaInfo{}, fmt.Errorf("sigstatus: the report on the sources of media is damaged: %w", err)
	}
	if m.Version != 1 {
		return MediaInfo{}, fmt.Errorf("sigstatus: the report on the sources of media is of version %d", m.Version)
	}
	if age := now.Sub(m.Time); age > MaxMediaAge || age < -time.Minute {
		return MediaInfo{}, ErrStale
	}
	return m, nil
}
