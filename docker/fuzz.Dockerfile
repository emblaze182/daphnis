# Coverage-guided fuzzing only: a nightly toolchain and cargo-fuzz,
# which builds libFuzzer. Kept apart from the build and test image, so the
# product's own builds never use a nightly compiler or this tool. Same base,
# pinned by digest.
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33

ARG NIGHTLY=nightly-2026-11-01
ARG CARGO_FUZZ=0.12.0
# The tool itself is built with the image's stable compiler, with its own
# locked dependencies; only the fuzz builds use the nightly.
RUN cargo install cargo-fuzz --version "$CARGO_FUZZ" --locked \
    && rustup toolchain install "$NIGHTLY" --profile minimal \
    && rustup default "$NIGHTLY" \
    && rm -rf /usr/local/cargo/registry

WORKDIR /work
