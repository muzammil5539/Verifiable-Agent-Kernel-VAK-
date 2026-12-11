# The vak command line tool in a container.
#
# VAK is a library; the image ships its `vak` binary. The default command is
# `vak mcp`, the kernel's MCP server, which speaks over stdio, so run the
# image with -i and no port:
#
#   docker build -t vak .
#   docker run -i --rm vak                         # MCP server on stdio
#   docker run --rm vak check calculator '{"operation":"add","operands":[1,2]}'
#
# For a durable, verifiable audit log, mount a directory with a config and an
# audit key (see cli/README.md):
#
#   docker run -i --rm -v "$PWD/vak:/data" vak mcp -c /data/vak.yaml --key /data/audit.key
#
# There is no HTTP server, so nothing listens on a port and there is no
# health endpoint.

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
FROM rust:1.97-bookworm AS builder

WORKDIR /app

# Only what the build reads. README.md and policies/cedar are compiled into
# the library with include_str!.
COPY Cargo.toml Cargo.lock README.md ./
COPY src/ src/
COPY cli/ cli/
COPY policies/ policies/
COPY benches/ benches/
COPY examples/ examples/
COPY tests/ tests/
COPY .github/skills/ .github/skills/

RUN cargo build --release --locked -p vak-cli \
    && strip target/release/vak

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim

# CA certificates come from the build image, so this stage needs no apt.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

RUN groupadd -r vak \
    && useradd -r -g vak -d /data -s /sbin/nologin vak \
    && mkdir -p /data \
    && chown vak:vak /data

COPY --from=builder /app/target/release/vak /usr/local/bin/vak
COPY --from=builder /app/policies/ /usr/share/vak/policies/

USER vak
WORKDIR /data

LABEL org.opencontainers.image.title="vak" \
      org.opencontainers.image.description="Verifiable Agent Kernel: policy-checked, audit-logged, receipted tool calls for AI agents" \
      org.opencontainers.image.url="https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-" \
      org.opencontainers.image.source="https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

ENTRYPOINT ["vak"]
CMD ["mcp"]
