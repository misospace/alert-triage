# Licensing and corresponding source

Alert Triage is distributed under [AGPL-3.0-only](../LICENSE). Commercial and private use are permitted under its terms. Independent third-party components retain their respective licenses.

## What ships, and under which license

The published artifact is the container image `ghcr.io/misospace/alert-triage`, built from the [Dockerfile](../Dockerfile). It contains:

| Component | Where it ships | License |
| --- | --- | --- |
| Alert Triage code (this repository) | the `/alert-triage` binary | AGPL-3.0-only ([LICENSE](../LICENSE)) |
| Go runtime and standard library | statically linked into the binary | BSD 3-Clause (text in [THIRD-PARTY-LICENSES](../THIRD-PARTY-LICENSES)) |
| gopkg.in/yaml.v3 v3.0.1 | statically linked into the binary | MIT and Apache License 2.0 (texts in [THIRD-PARTY-LICENSES](../THIRD-PARTY-LICENSES)) |
| Base image `gcr.io/distroless/static-debian13:nonroot` | image layers | Debian packages under their respective free licenses |

`gopkg.in/check.v1` appears in `go.sum` as a test dependency of yaml.v3. This program does not import it and it does not ship.

The image carries the notices at `/usr/share/doc/alert-triage/` (`LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES`) and labels itself with `org.opencontainers.image.licenses`, `org.opencontainers.image.source`, `org.opencontainers.image.version`, and `org.opencontainers.image.revision`. Image license metadata describes the project, not independently licensed base-image components or dependencies.

## Source delivery

Canonical source: https://github.com/misospace/alert-triage.

A repository URL alone points at a moving branch, so each release also delivers source pinned to the exact released revision:

- The release workflow attaches `alert-triage-<tag>-source.tar.gz` (for example `alert-triage-v1.2.3-source.tar.gz`) to the GitHub release for that tag (uploading to the release-please release when one already exists). It is a `git archive` of the tagged tree, so it carries the complete corresponding source of that revision, including the `Dockerfile` and build scripts.
- The `org.opencontainers.image.version` label records the release version (the tag without its leading `v`) and `org.opencontainers.image.revision` the commit it points at, so a published image can be matched to the `alert-triage-v<version>-source.tar.gz` archive attached to that release.
- Dependency versions are pinned in `go.mod` and `go.sum`. The source of each pinned dependency is available from its canonical repository at that version (yaml.v3 v3.0.1: https://github.com/go-yaml/yaml/tree/v3.0.1).

## Operators of modified versions

Operators of modified versions supporting remote network interaction must prominently offer the actual deployed version's corresponding source to remote users at no charge under AGPL section 13. Match source to the exact deployed revision, including modifications and required build and installation scripts. No secrets or unrelated repositories need to be published.

## Reproducible checks

`scripts/check-licensing.sh` fails when a required notice or source reference is missing or has drifted: a dependency added to `go.mod`, a Go toolchain bump not reflected in `THIRD-PARTY-LICENSES`, or a removed notice, label, or source-archive step. It runs in CI on every pull request and in the release workflow before the image is pushed. The CI `docker` job also builds each published platform (`linux/amd64`, `linux/arm64`) and verifies, per platform, that the notices are present inside the image and that the license, source, and revision labels are set. It then builds a single multi-platform image (the same invocation the release uses, without pushing) and checks that the resulting manifest index lists both published platforms. The release workflow runs that same local multi-platform build first and stops unless the manifest lists both platforms and each platform's config carries the revision and license labels. It then attaches the source archive to the GitHub release before pushing any image, so an image is never distributed before its corresponding source is delivered. PR builds never push, so after pushing the release workflow re-inspects the published manifest as a final confirmation: both platforms present, and each platform's config labeling the released revision and license.

## Open questions for maintainers

- **Base-image notices.** The distroless static image carries no package-manager metadata, so per-package Debian license notices cannot be extracted from it automatically. Bundling them would mean maintaining a manual list per base-image digest. Decide whether that is required or desirable for this distribution; until then the base image is documented here rather than bundled.
