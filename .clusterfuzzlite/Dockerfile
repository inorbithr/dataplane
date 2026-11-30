# ClusterFuzzLite builder: libFuzzer + the nightly Rust toolchain cargo-fuzz needs.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:99ce521d18330119973205ac941a46f3aa5a1b13eb41d193127d1a1321e95c84
# The image's nightly is older than the workspace rust-version; use the nightly pinned in
# mise.toml (`mise run capture:toolchain-check` fails when the two differ).
ENV RUSTUP_TOOLCHAIN=nightly-2026-10-05
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rust-src
COPY . $SRC/dataplane
WORKDIR $SRC/dataplane
COPY .clusterfuzzlite/build.sh $SRC/
