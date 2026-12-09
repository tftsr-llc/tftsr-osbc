# Appliance disk build fails on current Docker

## Description
`packaging/appliance/build.sh` passed the product image's bare ID (`sha256:...`) as the base of the boot layer. Docker 29 (containerd image store) looks that up as a registry name and the build fails with "failed to resolve source metadata for docker.io/library/sha256:...".

## Acceptance Criteria
- The appliance disk builds on a host with Docker 29.
- The boot layer is still built from exactly the product image that was inspected.

## Work Implemented
`build.sh` tags the product image `osbc-product-build:<image id>` and builds on that tag. Test: `TestTheBuildScriptBuildsOnATagNotABareImageID`.

## Testing Needed
Proven by a full disk build on the Rocky 9.8 build VM (Docker 29.10.1): disk written, checksum OK. Not covered by CI (the disk write needs root and loop devices).
