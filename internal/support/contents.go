// SPDX-License-Identifier: AGPL-3.0-only

package support

// Part is a part of a bundle, as the person who makes one sees it before.
type Part struct {
	ID    string `json:"id"` // the folder of its files in the bundle
	Title string `json:"title"`
	Holds string `json:"holds"`
	// Callers says that it holds telephone numbers or locations of callers.
	Callers bool `json:"callers"`
	// MaxBytes is the most text it may have; what is over it is left out, and the bundle says so.
	MaxBytes int64 `json:"max_bytes"`
}

const mb = 1 << 20

// Contents is everything a bundle can hold, in the order in which it is collected: what is small and says most comes first, because a limit of the whole bundle
// takes what comes last. internal/support/collect has a function for each of them, and a test that there is no other.
func Contents() []Part {
	return []Part{
		{"request", "Your words", "What happened, when, and what you expected; who made the bundle, the time it covers and the Call-ID", true, 1 * mb},
		{"node", "This SBC", "Its name and which node of a pair it is, the release, the versions of the packages, since when it runs", false, 2 * mb},
		{"services", "Services", "The state of every service of the SBC, and those that failed", false, 2 * mb},
		{"system", "Computer", "Disk, memory, load and the time source", false, 2 * mb},
		{"alarms", "Alarms", "The active alarms and those that are over", true, 8 * mb},
		{"status", "State", "Maintenance, high availability with what this node knows of the other one, trunks and calls in progress, what came of the calls at the last restart, revocation lists, call record writer", true, 8 * mb},
		{"console", "Console of the SBC", "A change that waits for its confirmation or could not be taken back, how far the system is closed, the SSH keys of osbcadmin (fingerprint and who added them) and when each key was last used and from where, the names of the captures and backups that are kept (not what is in them), and the commands that the audit log does not have yet", true, 8 * mb},
		{"license", "License", "Its state, limits and dates (not the license file)", false, 1 * mb},
		{"features", "Recording, i3 logging, text, SNMP", "The state of the call recording, the i3 logging, the text relay and the SNMP agent (no recording and no text)", false, 4 * mb},
		{"config", "Configuration", "The configuration in use, the candidate, the list of versions and the last 20 of them (a configuration holds no passwords)", false, 48 * mb},
		{"network", "Network", "Addresses, routes, neighbours, open ports, connections, and the rules of the firewall with their counters", false, 16 * mb},
		{"certificates", "Certificates", "The public part of the certificates: names, issuer, dates, fingerprint (no private key)", false, 4 * mb},
		{"upgrades", "Upgrades", "The journal of the upgrades of this SBC, and what came of the last one from the web interface", false, 4 * mb},
		{"trace", "SIP trace", "The traced calls that are in memory: headers and SDP without keys. With a Call-ID, only that call", true, 32 * mb},
		{"calls", "Call records", "The records of the calls of that time (the newest 20,000), and of the call with the Call-ID whenever it was", true, 48 * mb},
		{"audit", "Audit log", "Who changed what in that time", true, 32 * mb},
		{"metrics", "Measurements", "The numbers of the charts of the last 24 hours", false, 16 * mb},
		{"journal", "Journal", "What the services of the SBC, the signalling, the media, the kernel and the system wrote in that time", true, 256 * mb},
	}
}

// NeverIn says what no bundle holds.
func NeverIn() []string {
	return []string{"passwords", "private keys", "tokens and other credentials", "the key of the pair and the secrets of the trunks", "keys of encrypted calls", "the sound, the text and the recordings of calls"}
}
