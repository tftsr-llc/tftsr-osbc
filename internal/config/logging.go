// SPDX-License-Identifier: AGPL-3.0-only

package config

// Logging is how long the host keeps its journal. The section is optional: without it the journal is kept 30 days, as the image sets it.
type Logging struct {
	// RetentionDays is the age at which journald removes an entry (default 30, at least 7: a lower value deleted at the next restart of journald what
	// an incident of the last days needs, and sealing cannot show it). The size limits of the journal apply as well, and whichever
	// is reached first removes the oldest entries: a log drive (osbc-logdisk) is limited by its size, a machine without one by its 1 GB.
	RetentionDays int `json:"retention_days,omitempty"`
}

// Log retention default and bounds, in days.
const (
	DefaultRetentionDays = 30
	MinRetentionDays     = 7
	MaxRetentionDays     = 3650
)

// Retention returns the number of days the journal is kept, applying the default; it may be called on a nil section.
func (l *Logging) Retention() int {
	if l == nil || l.RetentionDays == 0 {
		return DefaultRetentionDays
	}
	return l.RetentionDays
}

func (l *Logging) validate() error {
	if l == nil {
		return nil
	}
	if d := l.Retention(); l.RetentionDays < 0 || d < MinRetentionDays || d > MaxRetentionDays {
		return bad("retention_days must be %d-%d", MinRetentionDays, MaxRetentionDays)
	}
	return nil
}
