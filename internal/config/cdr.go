// SPDX-License-Identifier: AGPL-3.0-only

package config

// CDR is the call detail record store of this node (docs/CDR.md). The section is optional: without it records are kept as the defaults say.
type CDR struct {
	// Enabled is false to switch the records off (nothing is captured or kept). Absent means on.
	Enabled *bool `json:"enabled,omitempty"`
	// RetentionDays is the age at which a file of records is removed (default 90).
	RetentionDays int `json:"retention_days,omitempty"`
	// MaxTotalMB is the most the records of this node may take on disk (default 512): the oldest files go first.
	MaxTotalMB int `json:"max_total_mb,omitempty"`
	// FileMB is the size at which the open file is closed and a new one made (default 16).
	FileMB int `json:"file_mb,omitempty"`
	// Fsync is batch (once for each batch of records, about once a second: the default), always (after every record) or none.
	Fsync string `json:"fsync,omitempty"`
}

// CDR defaults and bounds.
const (
	DefaultCDRRetentionDays = 90
	MaxCDRRetentionDays     = 3650
	DefaultCDRTotalMB       = 512
	MinCDRTotalMB           = 16
	MaxCDRTotalMB           = 65536
	DefaultCDRFileMB        = 16
	MaxCDRFileMB            = 256
)

// On says whether records are made; it may be called on a nil section.
func (c *CDR) On() bool { return c == nil || c.Enabled == nil || *c.Enabled }

// Retention returns the days records are kept, applying the default.
func (c *CDR) Retention() int {
	if c == nil || c.RetentionDays == 0 {
		return DefaultCDRRetentionDays
	}
	return c.RetentionDays
}

// TotalMB returns the size cap in megabytes, applying the default.
func (c *CDR) TotalMB() int {
	if c == nil || c.MaxTotalMB == 0 {
		return DefaultCDRTotalMB
	}
	return c.MaxTotalMB
}

// FileSizeMB returns the size of a file in megabytes, applying the default.
func (c *CDR) FileSizeMB() int {
	if c == nil || c.FileMB == 0 {
		return DefaultCDRFileMB
	}
	return c.FileMB
}

// FsyncMode returns the fsync policy, applying the default.
func (c *CDR) FsyncMode() string {
	if c == nil || c.Fsync == "" {
		return "batch"
	}
	return c.Fsync
}

func (c *CDR) validate() error {
	if c == nil {
		return nil
	}
	if d := c.Retention(); c.RetentionDays < 0 || d < 1 || d > MaxCDRRetentionDays {
		return bad("cdr.retention_days must be 1-%d", MaxCDRRetentionDays)
	}
	if m := c.TotalMB(); c.MaxTotalMB < 0 || m < MinCDRTotalMB || m > MaxCDRTotalMB {
		return bad("cdr.max_total_mb must be %d-%d", MinCDRTotalMB, MaxCDRTotalMB)
	}
	if f := c.FileSizeMB(); c.FileMB < 0 || f < 1 || f > MaxCDRFileMB {
		return bad("cdr.file_mb must be 1-%d", MaxCDRFileMB)
	}
	if c.FileSizeMB()*2 > c.TotalMB() {
		return bad("cdr.file_mb must be at most half of cdr.max_total_mb (the open file and the closed ones share the cap)")
	}
	switch c.FsyncMode() {
	case "batch", "always", "none":
	default:
		return bad("cdr.fsync must be batch, always or none")
	}
	return nil
}
