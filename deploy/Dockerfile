# homestead-server, the homestead CLI, and the agents it hands out (x86_64).
# Everything is compiled here on Linux, so no Windows machine is needed. The build stages run in parallel.
# Not simply `rust:1`. From 1.101.0 on, Rust needs GNU binutils 2.44 for Windows programs, and bookworm has 2.40. The
# agent then crashes whenever it starts: https://github.com/rust-lang/rust/issues/168322
FROM rust:1.100.1-bookworm AS source
WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE ./
COPY .cargo/ .cargo/
COPY installer/ installer/
COPY health-check/check.ps1 health-check/check.ps1
COPY crates/ crates/
RUN cargo fetch --locked

FROM source AS licenses
COPY deploy/licenses.py deploy/licenses.py
RUN python3 deploy/licenses.py > /LICENSES.txt

FROM source AS server
RUN cargo build --locked --release -p homestead-server --bins

FROM source AS windows-agent
RUN apt-get update && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-pc-windows-gnu
RUN cargo build --locked --release -p homestead-agent --target x86_64-pc-windows-gnu

FROM source AS linux-agent
RUN rustup target add x86_64-unknown-linux-musl
RUN cargo build --locked --release -p homestead-agent --target x86_64-unknown-linux-musl

# The Mac agent can only be built on a Mac. GitHub builds it there and puts it in deploy/ first. Without that file,
# the image has no Mac agent and the installer says so on Macs.
FROM debian:bookworm-slim AS mac-agent
COPY deploy/licenses.py deploy/homestead-agent-macos* /deploy/
RUN mkdir /agents && if [ -f /deploy/homestead-agent-macos ]; then install -m 755 /deploy/homestead-agent-macos /agents/; fi

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=licenses /LICENSES.txt /usr/local/share/homestead/
COPY --from=server /src/target/release/homestead-server /src/target/release/homestead /usr/local/bin/
COPY --from=windows-agent /src/target/x86_64-pc-windows-gnu/release/homestead-agent.exe /usr/local/share/homestead/agents/
COPY --from=linux-agent /src/target/x86_64-unknown-linux-musl/release/homestead-agent /usr/local/share/homestead/agents/homestead-agent-linux
COPY --from=mac-agent /agents/ /usr/local/share/homestead/agents/

ENV HOMESTEAD_DATA_DIR=/data \
    HOMESTEAD_BIND=0.0.0.0 \
    HOMESTEAD_TLS_PORT=8743 \
    HOMESTEAD_HTTP_BOOTSTRAP_PORT=8744 \
    HOMESTEAD_BUNDLED_AGENTS_DIR=/usr/local/share/homestead/agents \
    RUST_LOG=homestead_server=info,homestead_common=info

VOLUME ["/data"]
EXPOSE 8743 8744

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8744/health || exit 1

ENTRYPOINT ["/usr/local/bin/homestead-server"]
