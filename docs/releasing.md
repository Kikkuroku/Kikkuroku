---
title: "Releasing"
---

A release is a tag `vMAJOR.MINOR.PATCH` on `main` with a GitHub release holding everything an
operator downloads. [`scripts/release.sh`](../scripts/release.sh) builds and publishes it from
the checked-out commit; what counts as a breaking change, and so which number goes up:
[stability.md](stability.md).

## Before

1. **The version:** in `Cargo.toml` (`[workspace.package] version`, which every crate inherits)
   and as `appVersion` in `deploy/helm/kikkuroku/Chart.yaml`. The chart's own `version` goes up
   when the chart changes. Then `cargo update --workspace` so `Cargo.lock` follows.
2. **The changelog:** a section `## MAJOR.MINOR.PATCH - YYYY-MM-DD` in `CHANGELOG.md`, dated the
   day of the release, with what changed and, under **Breaking**, what to do about each
   breaking change: the section `## Unreleased` that changes add to along the way, renamed.
   The section becomes the release notes.
3. **The examples:** the version in the commands of `deploy/README.md`, `deploy/docker/Dockerfile`
   and `docs/start/features.md`.
4. All of it through a pull request, merged into `main`.

## The run

```sh
git switch main && git pull
scripts/release.sh --dry-run VERSION
scripts/release.sh VERSION
```

The dry run does everything but publish, into `dist/release/`, so the files and `notes.md`
can be looked at first. It also builds on another branch or with uncommitted changes and says
so, but it always builds the commit, never the working tree.

| Step | What it does |
|---|---|
| Checks | the tools (`cargo`, `cargo-deny`, `docker` with buildx, `helm`, `jq`, `gh`); the version in `Cargo.toml`, the chart and the changelog; a clean `main` equal to `origin/main`; no tag of that version yet |
| Gate | `cargo fmt --check`, clippy with all features, with the defaults and for `kc-server` without default features, `cargo deny check`, and the tests (with Docker, kept awake under `systemd-inhibit`) |
| Binaries | `kc-server` for `linux/amd64` and `linux/arm64` from the target `binary` of `deploy/docker/Dockerfile`: static, built with `cargo auditable` (the dependency list is inside the binary), packed with `LICENSE`, `NOTICE`, `README.md` and `CHANGELOG.md` as `kc-server-VERSION-linux-ARCH.tar.gz` |
| Documents | `openapi-admin-v1.json`, `openapi-account-v1.json`, `config-schema.json` and `realm-document-schema.json`, printed by the release binary itself (`kc-server openapi`, `config-schema`, `schema`) |
| Chart | `helm lint` and `helm package`; its default image is `REGISTRY/kikkuroku` |
| Checksums | `SHA256SUMS` over every file above |
| Image | `REGISTRY/kikkuroku:VERSION` for both architectures with an SBOM and provenance, pushed (in a dry run only built) |
| Chart, pushed | to `oci://REGISTRY/charts/kikkuroku`; the notes get the image's digest and the `helm install` line |
| Release | the annotated tag, pushed, and the GitHub release with the changelog section as notes and the files above |

The sources go into Docker builds as `git archive` of the commit, so neither untracked files
nor `target/` can reach a release. The image build runs the binaries' build step again on the
builder's cargo cache, where cargo finds them built already, so the image carries the same
binaries as the archives.

## Settings

| Variable | |
|---|---|
| `RELEASE_REGISTRY` | the registry (`REGISTRY` above) that gets the image and the chart: `ghcr.io/kikkuroku`, the default in `values.yaml`, unless set. Another one also becomes the default image of the packaged chart |
| `BUILDX_BUILDER` | the buildx builder. Building both architectures and attaching attestations needs one that is not the `docker` driver: `docker buildx create --name kikkuroku --driver docker-container`, then `BUILDX_BUILDER=kikkuroku` |
| `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` | cargo's parallel jobs (also inside the Docker build) and the test threads, to keep the machine usable |

Pushing needs logins to the registry, `docker login ghcr.io` and `helm registry login ghcr.io`
with a token that may write packages (`write:packages`), and `gh auth login` (or `GH_TOKEN`)
with write access to the repository. On GitHub, a package's first push makes it private: make
`kikkuroku` and `charts/kikkuroku` public in the organization's package settings once.

## After

The documentation site is not part of the run: publish it from the released commit with
`site/scripts/publish.sh` ([site/README.md](../site/README.md#publishing)).

## When a step fails

Nothing is published before the image: a failure up to there leaves only `dist/release/`, and
the run can be repeated. After it, finish by hand what is missing, in order: the chart
(`helm push dist/release/kikkuroku-CHART_VERSION.tgz oci://ghcr.io/kikkuroku/charts`), the tag
(`git tag --annotate --message "Kikkuroku VERSION" vVERSION && git push origin vVERSION`), then
`gh release create vVERSION --verify-tag --notes-file dist/release/notes.md` with the files of
`dist/release/`. A tag that was pushed is never moved: a broken release is followed by a patch
release.
