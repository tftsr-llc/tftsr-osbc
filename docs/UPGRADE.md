# Upgrading from a mounted ISO (M5)

There is **no internet-based upgrade**: the SBC never reaches out for software. A new OSBC ISO is mounted on the host and read from there. This page says what is built (slice 1: the trust in the medium) and what is not.

## The medium

An unpacked ISO has `repo/` (the packages), `manifest.json` and `manifest.json.sig`. The manifest (format 1, product `osbc`) names the version, the oldest version it can be upgraded from (`min_from`), the architecture and every file under `repo/` with its size and SHA-256. The signature is Ed25519 over `osbc-upgrade-manifest-v1\n` and the manifest bytes.

## Built: `osbc-upgrade verify -iso DIR [-keys DIR]`

Read-only. It changes nothing on the host. In this order, and each step refuses the medium:

1. The host's trusted keys are read from `/etc/osbc/upgrade-keys/*.pub` (64 hex digits each, not all zero). The folder and every file must be owned by root, plain files, and not writable by group or others; a folder that is not, or cannot be read, gives no key, a bad key file is said and skipped, and with no key at all nothing is verified. The keys are part of the installed image and are never fetched; more than one is allowed for a rotation.
2. The signature is checked against the manifest **before the manifest is read as data**.
3. The manifest is read strictly: one document, known fields only, a numeric `major.minor.patch` version, a path under `repo/` that is clean and relative, a lower-case SHA-256, at most 2000 files, `min_from` not above the version.
4. The layout comes before any package is read: anything in `repo/` that the manifest does not list (a package `dnf` would install), anything that is not a plain file or folder, more than 2000 entries (plus 100 folders) or nesting deeper than 8 refuses the medium. Everything is opened relative to the mounted root and never leaves it.
5. Every listed package is looked at without following links, opened without blocking (a pipe or device node on the medium must not hang or trigger the host), checked to be the very file that was looked at, and read once: its size and hash must be exactly as listed. A listed package that is missing, changed, swapped meanwhile or not a plain file refuses the medium.
6. It may upgrade this host only if the architecture is the same, the medium is **newer** than the host (no downgrade, no same version), and the host is not older than `min_from`. A development build (`dev`) is not upgraded.

A manifest is also read without parser differences: keys must be spelled exactly as defined, none twice, valid UTF-8, no unknown field.

## Built: `Stage` (what the install must use)

A medium can change under the reader (a virtual CD or USB stick served from elsewhere), so a package that was verified must not be read from the medium again. `upgrade.Stage(root, keys, dest)` verifies the medium and copies every package into a new folder (mode 0700, must not exist) while hashing it in the same pass; the copy is the bytes that were hashed, and a medium that fails leaves nothing behind. The install slice gives `dnf` that folder only (no network), and never reads or runs anything of the medium that the signed manifest does not list. It also refuses a medium that is not mounted read-only with `nodev,nosuid,noexec`, and should write an audit record (manifest hash, version, which key matched, result).

## Built: `osbc-upgrade-sign` (the release pipeline's tool, never on an SBC)

`genkey` makes the key pair (the private key mode 0600, never overwritten, no half file left on a failure), `manifest` lists `repo/` of an unpacked ISO (streaming the hashes) and writes `manifest.json` (a manifest a host would refuse is not written), `sign` signs it: it refuses a key file that others can read, and checks the tree as a host would before it leaves the signature (a tree that does not match its manifest gets none). The private key stays in the release environment; the production key should live in an HSM or an offline, encrypted store (the plain seed file is for the pipeline's own use only), and the upgrade key is used for upgrades only. Revocation or a minimum-version floor for a signed medium is not built.

## Not built yet

- The ISO itself (Kickstart, the same medium installs a new SBC), signing the RPMs (the manifest hash covers them meanwhile), and placing the public key and `osbc-upgrade` in the image.
- The upgrade: pre-flight (disk, license, export of the configuration), render with the new binaries and `kamailio -c` before any restart, quiesce and drain, the package upgrade from the verified repository only, the hardening checks after it, the health check, and the automatic rollback. On a pair: the standby first (quiesce, upgrade, resume), then a switchover, then the former active node (MAINTENANCE.md).
- Reaching it from the CLI, the API and the GUI.
