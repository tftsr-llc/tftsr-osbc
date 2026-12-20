# Upgrade medium verification (M5, slice 1)

## Description
The SBC upgrades from a mounted ISO and never fetches software. Before anything is changed the host must be able to say, from keys already on it, whether a medium is genuine, intact and allowed to upgrade it.

## Acceptance Criteria
- A medium signed by an untrusted key, unsigned, or with a changed manifest or package is refused; a rotated key works.
- A package the manifest does not list, a link, a missing or changed package is refused.
- A manifest is read strictly (one document, known fields, valid version, paths and hashes, bounded sizes).
- A downgrade, the same version, a host older than `min_from`, another architecture and a development build are refused.
- Key files are read only when they are plain files nobody but the owner can write.
- The release tool makes keys (private key 0600, never overwritten), the manifest and the signature, and what it makes is accepted by the verifier.

## Work Implemented
- `internal/upgrade` (manifest, signature, versions, keys, `Open` over a mounted tree with `os.OpenRoot`), `cmd/osbc-upgrade verify`, `cmd/osbc-upgrade-sign`, docs/UPGRADE.md, ROADMAP.

## Testing Needed
- Unit tests (run). 
- Later: a real ISO built by the pipeline and verified on a lab SBC; the upgrade itself is the next slices.
