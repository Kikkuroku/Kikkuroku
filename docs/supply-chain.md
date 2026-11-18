---
title: "Supply chain"
---

What the server is built from, how that is checked, and how fast findings are fixed (OWASP ASVS
15.1.1, 15.1.2, 15.2.1).

## Dependencies

Crates come from crates.io only. `Cargo.lock` is checked in, and the image builds with
`--locked`. `deny.toml` holds the rules `cargo deny` checks, over every feature and target:

- **Advisories:** a RustSec advisory against any crate in the graph fails the check. That covers
  vulnerable, unsound and unmaintained crates, and yanked versions too. An advisory that does not
  reach this server is ignored in `deny.toml`, by its id and with the reason.
- **Licenses:** permissive licenses are allowed, plus some others:
  - MPL-2.0, whose copyleft covers only the files of `imbl`, used unchanged;
  - CDLA-Permissive-2.0, for the root certificates of `webpki-roots`;
  - NCSA, for `libfuzzer-sys` in the fuzz workspace.

  The workspace's own crates are not published and are not checked.
- **Bans:** wildcard versions are refused. Several versions of one crate are only reported.
- **Sources:** no other registry and no git dependencies.

```sh
cargo install --locked cargo-deny
cargo deny check
cargo deny --manifest-path fuzz/Cargo.toml check
cargo deny --manifest-path load/Cargo.toml check
cargo deny --manifest-path sdk/rust/Cargo.toml check
```

The fuzz, load and SDK workspaces share the root `deny.toml`. An entry that one of them does
not need is therefore not reported as unused.

The check runs before every merge, alongside the lints and tests. Until CI runs it on a
schedule, an advisory published between two changes is found at the next change.

Ignored advisories:

| Advisory | Crate | Why |
|---|---|---|
| RUSTSEC-2026-0440 (unmaintained) | `astral-tokio-tar` | Reached only through `testcontainers` in tests; no release of it does without the crate. |
| RUSTSEC-2026-0543 (unmaintained) | `chrono` | No vulnerability is known. Every instant of the server goes through it (`kc_model::Timestamp`), so replacing it is its own change, due by 2027-02-16 ([issue 701](https://github.com/Kikkuroku/Kikkuroku/issues/701)). |

### The documentation site

The documentation site (`site/`) is built with npm packages. None of them is part of the server
or its image, and the built site is static HTML with the JavaScript of Starlight and Mermaid.

- `package-lock.json` pins every package, and `npm ci` installs exactly those.
- Versions were picked from releases at least about two weeks old (`npm install --before`),
  except where a security fix was newer.
- `npm audit` reports no advisories against them.
- The licenses are permissive, with a few exceptions:
  - the OFL-1.1 fonts;
  - MPL-2.0 and LGPL-3.0, both used unchanged, in the build tools (`lightningcss`, `sharp`'s
    `libvips`);
  - EPL-2.0 for `elkjs`, a layout engine Mermaid ships, also used unchanged.

### The Scala SDK

The Scala example and test component (`sdk/scala`) are built with sbt, the scala-wasm compiler
plugin and library (`io.github.scala-wasm`, Maven Central, pinned in `project/plugins.sbt`) and
`wit-bindgen-scala` 0.1.0 (crates.io). Neither reaches the server: what the server's tests load
are the components built from them, committed as fixtures.

## Remediation timeframes

The clock starts when the advisory is published, or when it becomes known here if that is later.
The deadline is for a release that fixes it.

| Finding | Within |
|---|---|
| Vulnerability, critical (CVSS 9.0 or more) or known to be exploited | 3 days |
| Vulnerability, high (7.0 to 8.9) | 7 days |
| Vulnerability, medium (4.0 to 6.9) | 30 days |
| Vulnerability, low; unsound code | 90 days |
| Unmaintained crate: replaced, or kept with its reason in `deny.toml` | 90 days |
| Yanked version | before the next merge |

- **Lower severity:** an advisory may count one class lower when the affected code is not reached
  by this server, for example a function that is never called or a feature that is not built.
  The reason goes into `deny.toml` beside the ignored id.
- **Review:** ignored ids are reviewed at every release.

Routine updates:
- **Crates:** `cargo update`, for compatible versions, before every release, and at least every
  90 days. Major versions follow when their changes are understood.
- **Rust toolchain:** the image's toolchain follows stable within 90 days. `rust-version` in
  `Cargo.toml` rises only when a dependency or a language feature needs it.
- **Base images and zig:** they are pinned by digest and checksum in `deploy/docker/Dockerfile`.
  They are moved forward at every release, and within the vulnerability timeframes above when the
  distroless base has an advisory.

## Bill of materials

- **Binary:** `cargo auditable` embeds the crate list in `kc-server`
  (`deploy/docker/Dockerfile`). `cargo audit bin`, Trivy or Grype read it from the binary or
  the image.
- **Image:** `--sbom=true` attaches BuildKit's SPDX SBOM, and `--provenance=mode=max` the
  build's provenance (`deploy/README.md`).
- **Release:** a CycloneDX SBOM of `kc-server` is published beside the image, one per
  architecture. It is built with the image's features and lists what the binary links, without
  test dependencies. The file is `crates/kc-server/kc-server_bin.cdx.json`:

```sh
cargo install --locked cargo-cyclonedx
cargo cyclonedx --manifest-path crates/kc-server/Cargo.toml \
  --no-default-features --features "postgres wasm" --target x86_64-unknown-linux-musl \
  --describe binaries --spec-version 1.6 --format json
```

## Signing

Images are not signed yet. Signing (cosign, keyless through the CI's identity) comes with
release automation. Until then, pull images by digest.
