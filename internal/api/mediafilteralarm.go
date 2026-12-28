// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
)

var mediaFilterIDs = []string{"media.dropped", "media.filter"}

const (
	mediaDropAlarm  = 500             // media packets refused in a minute: ten seconds of one call's audio
	mediaFilterLost = 2 * time.Minute // without a run
	mediaNoFilter   = 60              // seconds that the rules may be without the filter: a commit writes its file before it loads the rules
)

// mediaFilterConditions are the alarms of the closed media ports, from what osbc-mediafw saw. wanted: the running configuration closes a media address.
func mediaFilterConditions(now time.Time, wanted bool, st mediafw.Status, err error) []alarm.Condition {
	if !wanted {
		return nil
	}
	say := func(id, detail string) alarm.Condition {
		return alarm.Condition{ID: id, Detail: console.CleanLine(detail, 500)}
	}
	if err != nil || now.Sub(time.Unix(st.At, 0)) > mediaFilterLost {
		return []alarm.Condition{say("media.filter", "osbc-mediafw does not report: refused packets are not counted, and the addresses of host names are not kept current")}
	}
	var out []alarm.Condition
	if st.Dropped >= mediaDropAlarm {
		out = append(out, say("media.dropped", fmt.Sprintf("%d media packets were refused in the last minute: audio comes from addresses that no trunk lists (media_networks, proxy sets), and a call of that trunk has none", st.Dropped)))
	}
	var why []string
	if st.NoFilterSince != 0 && now.Unix()-st.NoFilterSince > mediaNoFilter {
		why = append(why, "the loaded firewall rules do not filter the media ports")
	}
	if st.Failed != "" {
		why = append(why, st.Failed)
	}
	if len(st.Unresolved) > 0 {
		why = append(why, "no address is known for "+strings.Join(st.Unresolved, ", ")+": audio from there is refused")
	}
	if len(why) > 0 {
		out = append(out, say("media.filter", strings.Join(why, "; ")))
	}
	return out
}
