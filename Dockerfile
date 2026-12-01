# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM rust:1.91.1-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
ARG BUILDARCH
ARG TARGETARCH
ARG CARGO_BUILD_JOBS=2
# Keep rustc, build scripts, libclang and protoc native when building for another CPU.
RUN set -eu; \
    case "$BUILDARCH/$TARGETARCH" in \
        amd64/amd64|arm64/arm64) extra='' ;; \
        arm64/amd64) extra='g++-x86-64-linux-gnu libc6-dev-amd64-cross' ;; \
        amd64/arm64) extra='g++-aarch64-linux-gnu libc6-dev-arm64-cross' ;; \
        *) echo "unsupported platform $BUILDARCH/$TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apt-get update; apt-get install -y --no-install-recommends \
        clang libclang-dev cmake pkg-config libssl-dev protobuf-compiler build-essential $extra; \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src/host
COPY host/ ./
RUN --mount=type=cache,id=till-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=till-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=till-target-${TARGETARCH},target=/src/host/target,sharing=locked \
    set -eu; \
    set --; bin=target/release/card-sidecar; strip=strip; \
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
        case "$TARGETARCH" in amd64) cpu=x86_64 ;; arm64) cpu=aarch64 ;; esac; \
        prefix=$cpu-linux-gnu; target=$cpu-unknown-linux-gnu; \
        target_env=$(echo "$target" | tr - _); upper=$(echo "$target_env" | tr '[:lower:]' '[:upper:]'); \
        rustup target add "$target"; \
        export "CARGO_TARGET_${upper}_LINKER=$prefix-gcc" "CC_$target_env=$prefix-gcc" \
            "CXX_$target_env=$prefix-g++" "AR_$target_env=$prefix-ar" \
            "BINDGEN_EXTRA_CLANG_ARGS_$target_env=--sysroot=/usr/$prefix -I/usr/$prefix/include"; \
        export CARGO_TARGET_DIR=target/cross-$BUILDARCH; \
        set -- --target "$target"; bin=$CARGO_TARGET_DIR/$target/release/card-sidecar; strip=$prefix-strip; \
    fi; \
    cargo build "$@" --jobs "$CARGO_BUILD_JOBS" --locked --release -p fedimint-card-sidecar --bin card-sidecar; \
    install -D -m 0755 "$bin" /out/card-sidecar; "$strip" /out/card-sidecar

FROM node:24-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530 AS fedi-runtime
ARG TARGETARCH
WORKDIR /opt/fedi-payout
COPY host/fedi-payout/package*.json ./
# The native crypto addon ships as a release asset outside the npm tarball.
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && \
    case "$TARGETARCH" in \
        arm64) cpu=arm64; digest=31c181376af0298bbd91e64ede09685f6830971f41c6158404006c6907d2ddc1 ;; \
        amd64) cpu=x64; digest=5a880046c21d6e6997acda6b999e1bc07b0400ceb90be06554fefff6dfe45249 ;; \
        *) exit 1 ;; \
    esac && \
    file=matrix-sdk-crypto.linux-$cpu-gnu.node && \
    dest=node_modules/@matrix-org/matrix-sdk-crypto-nodejs/$file && \
    node -e 'fetch(process.argv[1]).then(async r => { if (!r.ok) throw Error(r.status); require("fs").writeFileSync(process.argv[2], Buffer.from(await r.arrayBuffer())); })' "https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/releases/download/v0.7.0/$file" "$dest" && \
    echo "$digest  $dest" | sha256sum -c - && node -e 'require("@vector-im/matrix-bot-sdk")'
COPY host/fedi-payout/*.cjs ./
RUN node --test test.cjs supervise.test.cjs && rm test.cjs supervise.test.cjs

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
LABEL org.opencontainers.image.source="https://github.com/fedimintcard/fedimintcard" \
      org.opencontainers.image.title="Fedimint Card 4.1 Till" \
      org.opencontainers.image.description="Merchant till for Fedimint Card 4.0 and 4.1, with separate federation wallets and optional Fedi payouts."
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libssl3 \
    && rm -rf /var/lib/apt/lists/* && install -d -m 0700 -o 1000 -g 1000 /data
COPY --from=build /out/card-sidecar /usr/local/bin/card-sidecar
COPY --from=fedi-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=fedi-runtime /opt/fedi-payout /opt/fedi-payout
RUN chmod 0755 /opt/fedi-payout/supervise.cjs && ln -s /opt/fedi-payout/supervise.cjs /usr/local/bin/card-fedi-companions && \
    node -e 'require("/opt/fedi-payout/matrix.cjs")'
COPY LICENSE NOTICE /usr/share/doc/fedimintcard/
COPY host/vendor/fedimint-mintv2-common/LICENSE /usr/share/doc/fedimintcard/fedimint-mintv2-common.LICENSE
COPY host/vendor/iroh-0.35.0/LICENSE-MIT /usr/share/doc/fedimintcard/iroh.LICENSE-MIT
COPY host/vendor/iroh-0.35.0/LICENSE-BSD3 /usr/share/doc/fedimintcard/iroh.LICENSE-BSD3
COPY host/vendor/lockable-0.1.1/LICENSE-MIT /usr/share/doc/fedimintcard/lockable.LICENSE
COPY host/vendor/mainline-5.4.0/LICENSE /usr/share/doc/fedimintcard/mainline.LICENSE
COPY host/vendor/pkarr-3.10.0/LICENSE /usr/share/doc/fedimintcard/pkarr.LICENSE
RUN card-sidecar till admin --help >/dev/null
ENV CARD_DATA_DIR=/data TILL_ADMIN_LISTEN=0.0.0.0:9878 TILL_LISTEN=0.0.0.0:9877 TILL_REQUIRE_POS_TOKEN=true
USER 1000:1000
VOLUME ["/data"]
EXPOSE 9877 9878
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD curl -fsS http://127.0.0.1:9878/healthz >/dev/null || exit 1
ENTRYPOINT ["card-sidecar"]
CMD ["till", "admin"]
