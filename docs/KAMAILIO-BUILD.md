# Kamailio image (Rocky Linux 9)

`packaging/kamailio/Containerfile` builds `osbc-kamailio:dev`, used for
`kamailio -c` config checks and as the SBC runtime base:

    docker build -f packaging/kamailio/Containerfile -t osbc-kamailio:dev packaging/kamailio

## What is pinned

- Base image by digest: `rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4`.
- Repository: `packaging/kamailio/kamailio.repo` is committed and points at the
  exact release path `https://rpm.kamailio.org/rocky/$releasever/6.1/6.1.5/$basearch/`
  (not `latest`). `gpgcheck=1` and `repo_gpgcheck=1`; the repository publishes a
  signed `repodata/repomd.xml.asc`, which verifies against the key below.
- Signing key: `packaging/kamailio/RPM-GPG-KEY-kamailio` is committed (not
  fetched at build time). The Containerfile compares its primary-key
  fingerprint to `KAMAILIO_SIGNER_FPR` and fails the build on mismatch before
  `rpm --import`:

      13B5 5F7C 63EA 5879 DE92  9C5C BC1D ED8A 17A1 2EE1
      (Kamailio team RPM signing bot <rpm_bot@kamailio.org>)

- Package: `kamailio-6.1.5-0.el9.rocky` (exact NEVRA). Every module the
  generated config loads (kex corex tm tmx sl rr pv maxfwd textops siputils
  xlog sanity ctl rtpengine dialog) is in this
  base package. `kamailio -c` on a config loading all of them reports `config
  file ok`.
- Subpackages, the same version: `kamailio-tls` (TLS) and `kamailio-http_client`
  (the query to the LoST sidecar, [LOST.md](LOST.md); the `sworker` module it
  runs under is in the base package).

## Deferred to M2

`kamailio-lost` and `kamailio-secfilter` are intentionally not installed yet.

## Bumping

1. Pick the new release directory (list: `https://rpm.kamailio.org/rocky/9/6.1/`).
2. Change the version in the `baseurl` and section name of `kamailio.repo`.
3. Resolve the new NEVRA (`dnf repoquery kamailio` with only that repo enabled)
   and update the `dnf install` line in the Containerfile.
4. If the signing key changed, download the new key, review it, replace
   `RPM-GPG-KEY-kamailio`, compute the fingerprint
   (`gpg --show-keys --with-colons RPM-GPG-KEY-kamailio`, the first `fpr` line)
   and update `KAMAILIO_SIGNER_FPR` and this document.
5. Rebuild and confirm `kamailio -v` and `kamailio -c` on a rendered config.
6. Base image bump: `docker pull rockylinux:9`, read the digest with
   `docker image inspect --format '{{index .RepoDigests 0}}' rockylinux:9`, and
   update the `FROM` line (and `ROCKY_IMAGE` in `packaging/rtpengine/Containerfile`).
