// SPDX-License-Identifier: AGPL-3.0-only

package main

import "time"

// patience is how long these tests wait for something that should happen, and for one request. It only matters when something is
// broken; a shared CI runner under the race detector has taken more than 15 seconds to start a service.
const patience = 2 * time.Minute
