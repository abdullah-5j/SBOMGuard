FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS unpack
ARG TARGETARCH
COPY dist/ /dist/
RUN set -eu; case "$TARGETARCH" in \
    amd64) arch=x86_64; hash=405aa935af7714a13e6ba3a6135b1969cd45f8dc37dba04c86766aea7fe63730 ;; \
    arm64) arch=aarch64; hash=a9d313c6154ccf2746966d885ef19b3e7a32fe93402a81e55da3b2ddbcff71e5 ;; \
    *) exit 1 ;; esac; \
    file="/dist/sbomguard-1.0.0-$arch-unknown-linux-gnu.tar.gz"; \
    echo "$hash  $file" | sha256sum --check --strict; \
    mkdir /out; tar xzf "$file" -C /out --strip-components=1

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
LABEL org.opencontainers.image.source="https://github.com/abdullah-5j/SBOMGuard" \
      org.opencontainers.image.description="Verify CycloneDX 1.6 JSON SBOM merges and trace changed dependencies" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="MIT"
COPY --from=unpack /out/ /opt/sbomguard/
WORKDIR /data
USER 65532:65532
ENTRYPOINT ["/opt/sbomguard/sbomguard"]
CMD ["--version"]
