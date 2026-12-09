# CI builds the appliance image

## Description
Nothing in CI or `make integration` built the appliance image (the boot layer with the kernel module), so a build-breaking change passed every check and showed only when someone built a disk.

## Acceptance Criteria
- A pull request that breaks `packaging/appliance/Containerfile` fails CI.
- The build runs on a GitHub-hosted x86_64 runner, with the same command as a developer.

## Work Implemented
`make appliance-image` (product image, then `docker build --platform linux/amd64` of the appliance Containerfile) and an `appliance` job in `.github/workflows/ci.yml`. Test: `TestCIBuildsTheApplianceImage` in `internal/hygiene`.

## Testing Needed
The first run of the `appliance` job on GitHub. The Gitea workflow is unchanged: its runner is a container without Docker. The disk write (`packaging/appliance/build.sh`, root and loop devices) is not part of this job.
