# Kamailio image (Rocky Linux 9)

`packaging/kamailio/Containerfile` builds `osbc-kamailio:dev`, used for
`kamailio -c` config checks and as the SBC runtime base (`make kamailio-image`; the build context is `packaging/`):

    make kamailio-image

The packages come from the owner's RPM snapshot in Harbor ([BUILD-INPUTS.md](BUILD-INPUTS.md) section 7), not from `rpm.kamailio.org`: the build has no
repository and needs no network.

## What is pinned

- Base image by digest: `rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4`.
- Packages: the set `kamailio` of `packaging/rpms.list` (`kamailio-6.1.5-0.el9.rocky`, `kamailio-tls`, `kamailio-http_client`, the same version) and
  their dependencies, every RPM listed with its sha256 in `packaging/rpms.lock`, in the snapshot image pinned by `packaging/rpms.digest`.
- The snapshot is made from the upstream repository `packaging/rpms/upstream/kamailio.repo` (the exact release path
  `https://rpm.kamailio.org/rocky/$releasever/6.1/6.1.5/$basearch/`, `gpgcheck=1` and `repo_gpgcheck=1`), on the owner's machine only.
- Signing key: `packaging/rpm-keys/RPM-GPG-KEY-kamailio` is committed (not fetched at build time) and pinned by fingerprint in
  `packaging/rpm-keys/FINGERPRINTS`. The snapshot builder refuses a key with another fingerprint and an RPM that is not signed by a pinned key, and the
  install checks every package against the keys again (`gpgcheck=1`):

      13B5 5F7C 63EA 5879 DE92  9C5C BC1D ED8A 17A1 2EE1
      (Kamailio team RPM signing bot <rpm_bot@kamailio.org>)

- Every module the generated config loads (kex corex tm tmx sl rr pv maxfwd textops siputils
  xlog sanity ctl rtpengine dialog) is in the base package. `kamailio -c` on a config loading all of them reports `config
  file ok`.
- Subpackages, the same version: `kamailio-tls` (TLS) and `kamailio-http_client`
  (the query to the LoST sidecar, [LOST.md](LOST.md); the `sworker` module it
  runs under is in the base package).

## Deferred to M2

`kamailio-lost` and `kamailio-secfilter` are intentionally not installed yet.

## Bumping

1. Pick the new release directory (list: `https://rpm.kamailio.org/rocky/9/6.1/`).
2. Change the version in the `baseurl` and section name of `packaging/rpms/upstream/kamailio.repo`, and the three `kamailio` lines of
   `packaging/rpms.list` (and `--enablerepo=kamailio-...` in `packaging/rpms/resolve.sh`).
3. If the signing key changed, download the new key, review it, replace `packaging/rpm-keys/RPM-GPG-KEY-kamailio`, read its fingerprint
   (`gpg --show-keys --with-colons`, the first `fpr` line) and put it in `packaging/rpm-keys/FINGERPRINTS` and this document.
4. Refresh the snapshot (`scripts/build-input-images.sh rpms`, [BUILD-INPUTS.md](BUILD-INPUTS.md) section 7), review the lock diff, push, pin.
5. Rebuild and confirm `kamailio -v` and `kamailio -c` on a rendered config.
6. Base image bump: copy the new image into Harbor (BUILD-INPUTS.md section 3), then update the digest in the `ARG ROCKY_IMAGE` lines and the `Makefile`
   (a test keeps them equal), and refresh the snapshot.
