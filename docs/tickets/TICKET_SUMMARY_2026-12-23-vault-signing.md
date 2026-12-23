# Release manifests signed by a key in Vault

## Description

The upgrade medium is signed with an Ed25519 key that every SBC trusts. The release tool could only use a private key in a file. The owner decided on 2026-12-23 that the key lives in Vault and never leaves it.

## Acceptance Criteria

- `osbc-upgrade-sign sign` can use a transit key of Vault; a host accepts the medium with no change on its side.
- A signature that is not of the public key the hosts have is not written.
- Vault is not asked to sign a tree that does not match its manifest.
- The token is sent to the named https server only and is never printed.
- Signing with a key file works as before.

## Work Implemented

- `sign -vault-key MOUNT/KEY -pub FILE` and `pubkey -vault-key MOUNT/KEY -pub FILE` (`cmd/osbc-upgrade-sign/vault.go`).
- `upgrade.CheckTree` and `upgrade.SignedBytes`; the tree is now checked before a signature is made, with a key file too.
- After the security review: an old signature never survives a failed run; the key version can be named; an address with a path, a query or a namespace is refused; public keys are read with the check of the hosts; only plain, small files are read; the tool says what it signed.
- `docs/UPGRADE.md`.

## Testing Needed

- Done: unit tests against a stand-in for Vault over TLS (good path, wrong key, wrong signature, errors, a refused token, a redirect, no encryption, a changed tree, flags).
- Open: a signature by the real Vault, once the release key exists there.
