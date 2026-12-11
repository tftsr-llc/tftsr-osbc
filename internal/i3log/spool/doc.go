// SPDX-License-Identifier: AGPL-3.0-only

// Package spool is the durable spool and the sender of NENA i3 LogEvents (docs/I3-LOGGING.md). Nothing in the SBC's configuration, rendering or
// services uses it yet.
//
//   - Submit hands an event to a bounded memory intake and returns at once: a stuck disk or Logging Service never holds a call.
//   - One writer goroutine appends every event to one on-disk queue per Logging Service (append-only segment files, a record per event with a length
//     and a CRC, one fsync per batch) and a cursor per queue.
//   - One sender goroutine per Logging Service reads its queue in order and posts with an i3log.Client, retrying with a jittered, capped backoff.
//
// The spool directory is 0700 and its files 0600, owned by the service's user; nothing is opened through a symbolic link. A record that is torn by
// a crash is dropped at the next start; the records before it are never touched. Delivery is at least once.
package spool
