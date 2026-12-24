// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"errors"
	"slices"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

const alarmState = "/var/lib/osbc/alarms.json" // of the management service, which decides what is an alarm

// showAlarms reads what the management service wrote last, so that it can be asked also when that service does not run.
func showAlarms(ctx context.Context, j *job) error {
	e, err := alarm.New(j.path(alarmState), j.Now)
	if err != nil {
		return errors.New("the alarms cannot be read: see show status")
	}
	if m, err := j.units(ctx); err == nil && m["osbc-api.service"].active != "active" {
		j.say("The management service does not run: these are the alarms of the time when it did.")
	}
	l := e.Active()
	if len(l) == 0 {
		j.say("No alarm is active.")
		return nil
	}
	slices.SortStableFunc(l, func(a, b alarm.Alarm) int { return b.Raised.Compare(a.Raised) })
	j.say("%-8s  %-16s  %-3s  %-28s  %s", "SEVERITY", "SINCE (UTC)", "ACK", "ALARM", "WHAT IT IS")
	for _, a := range l {
		ack := "no"
		if a.Acked {
			ack = "yes"
		}
		name, what := a.ID, a.Title
		if a.Key != "" {
			name += " " + a.Key
		}
		if a.Detail != "" {
			what += " (" + a.Detail + ")"
		}
		j.say("%-8s  %-16s  %-3s  %-28s  %s", a.Severity, a.Raised.UTC().Format("2006-01-02 15:04"), ack, console.CleanLine(name, 80), console.CleanLine(what, 700))
	}
	return nil
}
