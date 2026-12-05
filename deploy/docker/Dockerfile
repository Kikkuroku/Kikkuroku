# syntax=docker/dockerfile:1
#
# kc-server as a static binary on distroless (no libc, no shell), running as a non-root user,
# for linux/amd64 and linux/arm64. From the repository root:
#
#   docker buildx build --file deploy/docker/Dockerfile \
#     --platform linux/amd64,linux/arm64 --sbom=true --provenance=mode=max \
#     --build-arg VERSION=0.1.0 --build-arg REVISION="$(git rev-parse HEAD)" \
#     --tag registry.example.com/kikkuroku:0.1.0 --push .
#
# Every architecture is cross-compiled for musl on the build platform, with zig as the C
# compiler and linker. FEATURES selects the server's features: postgres and wasm (the default),
# otel, keycloak-compat. The in-memory development storage (memory) stays out of images. JOBS
# limits cargo's parallel jobs. The target `binary` holds the binary alone, for
# `--output type=local`.

ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:b8e062b1c3a80183df83d9ba187cadd2b5ab84bc78d453dbfeb2fccd5f982247
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:18f4cc26c9ffa7f20a359298be7deadac5c607c8e03a02b8119f1a5fc2f82c99

FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS toolchain
ARG BUILDARCH
ARG ZIG_VERSION=0.16.0
ARG ZIG_SHA256_AMD64=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00
ARG ZIG_SHA256_ARM64=ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17
ARG CARGO_AUDITABLE_VERSION=0.7.7
ARG CARGO_ZIGBUILD_VERSION=0.24.0
RUN apt-get update \
    && apt-get install --yes --no-install-recommends wget xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && case "${BUILDARCH}" in \
        amd64) zig_arch=x86_64 zig_sha256="${ZIG_SHA256_AMD64}" ;; \
        arm64) zig_arch=aarch64 zig_sha256="${ZIG_SHA256_ARM64}" ;; \
        *) echo "unsupported build platform: ${BUILDARCH}" >&2; exit 1 ;; \
    esac \
    && wget --quiet --output-document=/tmp/zig.tar.xz \
        "https://ziglang.org/download/${ZIG_VERSION}/zig-${zig_arch}-linux-${ZIG_VERSION}.tar.xz" \
    && echo "${zig_sha256}  /tmp/zig.tar.xz" | sha256sum --check --quiet - \
    && mkdir /opt/zig \
    && tar --extract --xz --file=/tmp/zig.tar.xz --directory=/opt/zig --strip-components=1 \
    && rm /tmp/zig.tar.xz
ENV PATH="/opt/zig:${PATH}"
RUN cargo install --locked cargo-auditable --version "${CARGO_AUDITABLE_VERSION}" \
    && cargo install --locked cargo-zigbuild --version "${CARGO_ZIGBUILD_VERSION}" \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl

FROM toolchain AS toolchain-amd64
ENV RUST_TARGET=x86_64-unknown-linux-musl

FROM toolchain AS toolchain-arm64
ENV RUST_TARGET=aarch64-unknown-linux-musl

FROM toolchain-${TARGETARCH} AS build
ARG TARGETARCH
ARG FEATURES="postgres wasm"
ARG JOBS
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=kikkuroku-cargo-registry-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/root/.cache,id=kikkuroku-zig-cache-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/src/target,id=kikkuroku-musl-target-${TARGETARCH},sharing=locked \
    ulimit -n "$(ulimit -H -n)" \
    && cargo auditable zigbuild --locked --release --target "${RUST_TARGET}" ${JOBS:+--jobs "${JOBS}"} \
        --package kc-server --no-default-features --features "${FEATURES}" \
    && install -D "target/${RUST_TARGET}/release/kc-server" /out/kc-server

FROM scratch AS binary
COPY --from=build /out/kc-server /kc-server

FROM ${RUNTIME_IMAGE}
ARG VERSION=0.1.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="kikkuroku" \
      org.opencontainers.image.description="Identity and access management server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/kc-server /usr/local/bin/kc-server
USER 65532:65532
# The container's network is the boundary: probes and scrapers reach the management port from
# outside it. The binary alone listens there on loopback only.
ENV KC_MANAGEMENT__BIND=0.0.0.0:9000
EXPOSE 8080 9000
ENTRYPOINT ["/usr/local/bin/kc-server"]
CMD ["serve"]
