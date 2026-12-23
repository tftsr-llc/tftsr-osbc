# The SBC's own programs are an RPM

## Description

`osbc-upgrade` moves packages, but the programs, units and settings of this repository were copied into the image and belonged to no package, and the tool asked for the media relay by a name the package manager does not have. On a real SBC it would have refused every upgrade before changing anything. This makes the package `osbc`, installs it in the image, and corrects the names. It is the ground for the ISO. Design: [UPGRADE.md](../UPGRADE.md).

## Acceptance Criteria

- `rpm -q osbc kamailio kamailio-tls kamailio-http_client ngcp-rtpengine ngcp-rtpengine-kmod-src` answers on the image, and `rpm -V osbc` finds nothing changed.
- The image has the same files, modes, owners, users and enabled units as before.
- After an upgrade, a downgrade or a reinstallation of the signalling service or the session database, their configuration folders belong to root again.
- Installing the package on a running SBC restarts nothing.

## Work Implemented

- `packaging/osbc`: the spec, the table of files, the list of units, `osbc-settle`.
- `packaging/sbc/Containerfile`: a stage that builds the package; the image installs it and checks the result. `make osbc-rpm`.
- `internal/upgrade`: the names of the packages, with a test that takes them from what the image installs.
- `internal/imagesteps`: reads the package for the tests that say what must be in the image.

## Testing Needed

- Unit tests; the image build, which fails when a file, an owner or a unit is not as it should be.
- In a container of the image: upgrade to a newer version, downgrade, reinstallation of `kamailio` and `valkey`.
- On the lab: `osbc-upgrade apply` from a real medium, with the ISO.

## Security review

Two rounds. Fixed: systemd was never told to read the units of the new release; the way back could leave the configuration folder of the signalling service to its user and the node quiesced; a medium that lacks a package was taken, and a later way back would have been called done with a package at the wrong version; a failure of the setup script was not seen; a unit that only one release has, or a helper that was broken before, made the restart fail and the way back with it; a race in the setup script. Open (low): SELinux labels and the scripts of the other packages are to be looked at on an enforcing host, with the first real medium.
