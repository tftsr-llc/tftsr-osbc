# Revocation lists of the peers' CAs: the cache, the setting and the TLS profile

## Description
Owner decision (2026-12-03): fetch certificate revocation lists only from addresses named in the configuration; refuse a revoked certificate while a good list is kept; with no list kept do not check and raise a major alarm; refresh every 6 hours. This is the first part: the list cache, the configuration setting and the rendering. The fetch timer, the alarms and the live test follow.

## Acceptance Criteria
- `tls_contexts[].crl_urls` (http/https, no credentials/query/fragment, at most 16, needs `ca_file`) is validated.
- `internal/crl` fetches only those addresses (no redirect, size and time limits), keeps a list only when an authority of the context signed it, it is current and not older than the kept one, and every authority has one; a failed refresh leaves the kept lists.
- tls.cfg names `crl = /var/lib/osbc-crl/<context>.pem` only for a context that has addresses and a good list kept; `osbc-apply` supplies that from the disk at apply time.

## Work Implemented
`internal/crl` (Refresh, Cached, Kept), `config.TLSContext.CRLURLs`, `render.KamailioWith`/`Runtime`, `cfgstore.SystemApplier.Runtime`, `osbc-apply` wiring, docs/CONFIG.md, golden document (optional field).

## Testing Needed
Unit tests (all in place). Not yet: the timer that calls Refresh, `tls.reload` after a list changes, the alarms (`tls.crl.missing`, `.stale`, `.expired`), and a live test where Kamailio refuses a revoked peer; those are the next PRs. Until the timer exists nothing fills the cache, so the setting has no effect.

## Security review (round 1) and what is known
Fixed: the directory is root-owned `/var/lib/osbc-crl` (0750 root:kamailio, tmpfiles), checked before it is written or read (not a link, ours, not group or world writable); a kept file with anything but lists in it (a certificate would become trust in the signalling service) is damaged; a list counts for an authority only by its name and key identifier as well as its signature; replay is checked against the same authority's list only, by date when there is no number; `Kept` re-checks the kept lists against the context's current CA file; no list valid in the future, none with an unread critical extension or a SHA-1 signature.
**Known, for the next PR (the timer):** the signalling service keeps the list it loaded: when it ends, every peer of the context is refused until the config is applied again (which then drops the list) or the service is told to reload; the timer must re-apply when a list moves to ended, and raise `tls.crl.*` alarms before. Peers that send intermediate certificates need those authorities in `ca_file` (documented in CONFIG.md); the live test will show it. The addresses are as the owner configured them: nothing is blocked (loopback or link-local included), the answer must still be a list signed by the context's authority.
