FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder

WORKDIR /workspace
COPY . .

RUN rustup target add wasm32-wasip1 \
    && cargo build --locked --release --target wasm32-wasip1 -p envoy-libperfusion

FROM scratch

COPY --from=builder /workspace/target/wasm32-wasip1/release/envoy_libperfusion.wasm /plugin.wasm
