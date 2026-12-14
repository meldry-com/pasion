# Releasing

Pasion follows the same release cadence as Palpo, meaning usually one full release cycle every two weeks, with one week of release candidates.

## GitHub Action workflows

There are four main GitHub Action workflows involved in releasing Pasion:

### [`translations-download` workflow]

This workflow downloads the latest translations from [Localazy] onto the target branch.
It is intended to be run before the start of each release cycle on the main branch and before each release on the release branch.

Before running it, make sure to review pending translations in [Localazy], enabling new languages that pass the 70% threshold.

### [`release-branch` workflow]

This workflow starts a new major/minor release branch and bumps the version to the next major/minor pre-version.
It will tag the version, triggering the `build` workflow for it.

The next major/minor pre-version is computed from the current version on the main branch, so it works as follows:

 - `v1.2.3` will become `v2.0.0-rc.0` for a major release
 - `v1.2.3` will become `v1.3.0-rc.0` for a minor release

The release branch will be called `release/vX.Y`, and a PR will be automatically opened to merge it into the main branch.


### [`release-bump` workflow]

This workflow bumps the version on a release branch to either the next stable version or the next release candidate version.
This *cannot* be run on the main branch (and will fail if you try).

This workflow has three meaningful inputs:

 - The release branch to bump
 - Whether the release is a pre-release or not:
   - If it is a pre-release, `v1.2.3-rc.0` will become `v1.2.3-rc.1`, and `v1.2.3` will become `v1.2.4-rc.0`.
   - If it is not a pre-release, `v1.2.3-rc.0` will become `v1.2.3`, and `v1.2.3` will become `v1.2.4`.
 - Whether the release branch should be merged back into the main branch or not. In most cases, this should be enabled unless doing a release on a previous release branch.

### Container publication

The [release workflow](https://github.com/meldry-com/pasion/actions/workflows/release.yaml) builds Linux amd64 and arm64 images after the quality checks pass:

- **Pull requests**: build and smoke-test the images locally on the runners without pushing.
- **Branch snapshots (`main`, `release/**`)**: publish multi-architecture snapshot images to **GHCR only** (`ghcr.io/meldry-com/pasion`). `main` builds publish `edge`, `main`, and `sha-<7-character commit SHA>` without updating `latest`.
- **Releases (`v*` tag push, `release: published`, or `workflow_dispatch` with `release_tag`)**: publish identical multi-architecture images to both [Docker Hub](https://hub.docker.com/r/meldry/pasion) (`docker.io/meldry/pasion`) and GHCR (`ghcr.io/meldry-com/pasion`). When a `v*` tag push and GitHub Release publication occur together, the workflow automatically deduplicates the build so images are published once.

Configure the Actions secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (using a Docker Hub Access Token with Read & Write access to `meldry/pasion`). Release publishing strictly requires both secrets and fails explicitly if credentials are missing, authentication fails, or pushing fails.

Image version tags strip the leading `v` per Docker / OCI convention:

- Stable `>= 1.0` releases such as `v1.2.3` publish `1.2.3`, `1.2`, `1`, `sha-<short>`, and `latest` (floating tags `1.2`, `1`, and `latest` are guarded against SemVer regression on older branch backports and respect GitHub's `make_latest` setting).
- Stable `0.x` releases such as `v0.2.0` publish `0.2.0`, `0.2`, `sha-<short>`, and `latest` (without a floating `0` tag).
- Pre-releases (e.g. `v1.2.3-rc.1` or releases marked as pre-release) publish `1.2.3-rc.1` and `sha-<short>` without updating floating minor/major tags or `latest`.

The workflow inspects every published GHCR and Docker Hub tag for both `linux/amd64` and `linux/arm64` manifests, performs an anonymous `docker pull` and `--version` smoke test against Docker Hub on release runs, signs the GHCR manifest with Cosign, and appends pull commands and digests to the GitHub Release notes.

## Changelog generation

Changelogs are automatically generated from PR titles and labels.

The configuration for those can be found in the `.github/release.yml`, but the main labels to be aware of are:

 - `T-Defect`: Bug fixes
 - `T-Enhancement`: New features
 - `A-Admin-API`: Changes to the admin API
 - `A-Documentation`: Documentation
 - `A-I18n`: Translations
 - `T-Task`: Internal changes
 - `A-Dependencies`: Dependency updates

They are calculated based on the previous release. For release candidates, this includes the previous release candidate.

## Undrafting releases

Releases are manually undrafted when the release is ready to be published.
At this point, the releaser should check the changelog and ensure the "Set as pre-release" and "Set as latest release" checkboxes are checked as appropriate.

## Full release process

 - Start a new release cycle:
   1. Run the [`translations-download` workflow] on the main branch.
   1. Wait for the [translation download PR] to be automatically merged.
   1. Run the [`release-branch` workflow] on the main branch.
   1. Wait for [CI to churn] and the [draft release to appear]. This takes about 30 minutes.
   1. Double-check the changelog on the draft release.
   1. Check the "Set as pre-release" checkbox, and publish the release.
   1. Delete the N-2 release branch on [Localazy](https://localazy.com/console/branching), meaning that once the 0.16 release cycle begins, the 0.14 release branch will be deleted.
 - Create new release candidates if needed:
   1. Run the `translations-download` workflow on the release branch.
   1. Wait for the [translation download PR] to be automatically merged.
   1. Run the [`release-bump` workflow] on the release branch, with the `rc` input **checked**.
   1. Wait for [CI to churn] and the [draft release to appear]. This takes about 30 minutes.
   1. Double-check the changelog on the draft release.
   1. Check the "Set as pre-release" checkbox and publish the release.
 - Create a new stable release:
   1. Run the [`translations-download` workflow] on the release branch
   1. Wait for the [translation download PR] to be automatically merged
   1. Run the [`release-bump` workflow] on the release branch, with the `rc` input **unchecked**.
   1. Wait for [CI to churn] and the [draft release to appear]. This takes about 30 minutes.
   1. Double-check the changelog on the draft release.
   1. Check the "Set as latest release" checkbox and publish the release.

[Localazy]: https://localazy.com/p/pasion
[`translations-download` workflow]: https://github.com/taidge/pasion/actions/workflows/translations-download.yaml
[`release-branch` workflow]: https://github.com/taidge/pasion/actions/workflows/release-branch.yaml
[`release-bump` workflow]: https://github.com/taidge/pasion/actions/workflows/release-bump.yaml
[`release` workflow]: https://github.com/taidge/pasion/actions/workflows/release.yaml
[translation download PR]: https://github.com/taidge/pasion/pulls?q=is%3Apr+label%3AA-I18n
[CI to churn]: https://github.com/taidge/pasion/actions/workflows/release.yaml?query=event%3Apush+actor%3Amatrixbot
[draft release to appear]: https://github.com/taidge/pasion/releases
