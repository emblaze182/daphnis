# Build and test image. Works on arm64 now, and on x86-64 later with no change.
# The base image is pinned by digest, so a changed tag cannot slip in.
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33

RUN rustup component add clippy rustfmt

# Lint also checks a 32-bit build (armv7). ring and aws-lc compile C even
# for that check, so the image has armv7's C compiler too.
RUN rustup target add armv7-unknown-linux-gnueabihf
ENV CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc

# iproute2 sets up the interfaces of the discovery test.
# linux-perf profiles where the CPU time goes (./run moqt-profile); it needs
# the PERFMON capability, which only that command grants.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 linux-perf \
       gcc-arm-linux-gnueabihf libc6-dev-armhf-cross \
    && rm -rf /var/lib/apt/lists/*

# cargo-deny checks dependencies against the RustSec advisories, allowed
# sources and licences. A release binary, pinned by version and
# SHA-256, so installing it compiles and runs no third-party code.
ARG DENY_VERSION=0.20.2
RUN set -eu; \
    case "$(uname -m)" in \
      aarch64) target=aarch64-unknown-linux-musl; sum=995c82be0defc7a025cae49a2aa2644ce8245c9a3318fc4103907c6a285e8c7d ;; \
      x86_64) target=x86_64-unknown-linux-musl; sum=9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f ;; \
      *) echo "no cargo-deny for $(uname -m)"; exit 1 ;; \
    esac; \
    name=cargo-deny-$DENY_VERSION-$target; \
    curl -sSfL -o /tmp/deny.tar.gz \
      "https://github.com/EmbarkStudios/cargo-deny/releases/download/$DENY_VERSION/$name.tar.gz"; \
    echo "$sum  /tmp/deny.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/deny.tar.gz -C /tmp; \
    install -m 0755 "/tmp/$name/cargo-deny" /usr/local/cargo/bin/cargo-deny; \
    rm -rf /tmp/deny.tar.gz "/tmp/$name"

WORKDIR /work
