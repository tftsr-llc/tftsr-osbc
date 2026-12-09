// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strconv"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// JournalRetentionPath is where the retention of the journal is installed on the SBC (the name in deploy's table is "journal-retention-days"): a number of days
// and nothing else. The helper that installs the configuration writes this file and only this directory; the unit osbc-journal-retention.service, which the
// helper starts, checks the number and makes the drop-in of journald (JournalDropInPath) from it, so nothing the helper writes can be a setting of journald.
const JournalRetentionPath = "/etc/osbc-journal/retention_days"

// JournalDropInPath is the drop-in of journald that the unit makes: MaxRetentionSec and nothing else. It sorts after the image's own (50-osbc-appliance.conf in
// /usr/lib) and the one of a log drive (60-osbc-logdisk.conf in /run), so it has the last word on the age, and before 99-osbc-enforce.conf, which has the last
// word on Seal= and Storage=.
const JournalDropInPath = "/etc/systemd/journald.conf.d/61-osbc-retention.conf"

// JournalRetention renders the file the helper installs, or "" for a configuration without a logging section (the unit then removes its drop-in and the
// image's 30 days apply). The value is a number that validation bounded, never a string of the configuration.
func JournalRetention(c config.Config) string {
	if c.Logging == nil {
		return ""
	}
	return strconv.Itoa(c.Logging.Retention()) + "\n"
}
