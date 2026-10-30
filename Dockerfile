# syntax=docker/dockerfile:1
#
# kc-server on a distroless base, running as a non-root user, for linux/amd64 and linux/arm64:
#
#   docker buildx build --platform linux/amd64,linux/arm64 --sbom=true --provenance=mode=max \
#     --build-arg VERSION=0.1.0 --build-arg REVISION="$(git rev-parse HEAD)" \
#     --tag registry.example.com/kikkuroku:0.1.0 --push .
#
# Every architecture is cross-compiled on the build platform. FEATURES selects the server's
# features: postgres, otel, keycloak-compat.

ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:b8e062b1c3a80183df83d9ba187cadd2b5ab84bc78d453dbfeb2fccd5f982247
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:3ee00291cf386ec52a552e6a858d555debd74776eb4bfa53fa3df2cd6677515e

FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS toolchain
ARG CARGO_AUDITABLE_VERSION=0.7.7
RUN cargo install --locked cargo-auditable --version "${CARGO_AUDITABLE_VERSION}"

FROM toolchain AS toolchain-amd64
ENV RUST_TARGET=x86_64-unknown-linux-gnu \
    CROSS_PACKAGES="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc

FROM toolchain AS toolchain-arm64
ENV RUST_TARGET=aarch64-unknown-linux-gnu \
    CROSS_PACKAGES="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc

FROM toolchain-${TARGETARCH} AS build
ARG TARGETARCH
ARG FEATURES=postgres
RUN if [ "$(dpkg --print-architecture)" != "${TARGETARCH}" ]; then \
        apt-get update \
        && apt-get install --yes --no-install-recommends ${CROSS_PACKAGES} \
        && rm -rf /var/lib/apt/lists/*; \
    fi \
    && rustup target add "${RUST_TARGET}"
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=kikkuroku-cargo-registry,sharing=shared \
    --mount=type=cache,target=/src/target,id=kikkuroku-target-${TARGETARCH},sharing=locked \
    cargo auditable build --locked --release --target "${RUST_TARGET}" \
        --package kc-server --no-default-features --features "${FEATURES}" \
    && install -D "target/${RUST_TARGET}/release/kc-server" /out/kc-server

FROM ${RUNTIME_IMAGE}
ARG VERSION=0.1.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="kikkuroku" \
      org.opencontainers.image.description="Identity and access management server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/kc-server /usr/local/bin/kc-server
USER 65532:65532
EXPOSE 8080 9000
ENTRYPOINT ["/usr/local/bin/kc-server"]
CMD ["serve"]
