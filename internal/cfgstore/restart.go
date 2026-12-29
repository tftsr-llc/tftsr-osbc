// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"log"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// noteRestart keeps the report of a restart for the caller (TakeRestartReport) and writes it to the journal.
func (a *SystemApplier) noteRestart(since time.Time) {
	if a.RestartReport == nil {
		return
	}
	r := a.RestartReport(since)
	a.report.Store(r)
	if r != nil {
		log.Printf("cfgstore: %s", strings.Join(r.Lines(), "; "))
	}
}

// TakeRestartReport is what the last apply's restart of the signalling service did to the calls, nil when it made none or nothing is known; it is forgotten then.
func (a *SystemApplier) TakeRestartReport() *keepcalls.Report { return a.report.Swap(nil) }
