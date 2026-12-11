#!/usr/bin/env bash
# Install step for the docs site on Vercel (see vercel.json): downloads the
# mdBook release binary, checks its SHA-256 and unpacks it to /tmp/mdbook.
# Kept in a script because Vercel limits installCommand to 256 characters.
set -euo pipefail

version="v0.5.4"
sha256="3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7"
url="https://github.com/rust-lang/mdBook/releases/download/${version}/mdbook-${version}-x86_64-unknown-linux-gnu.tar.gz"

curl -sSfL -o /tmp/mdbook.tar.gz "$url"
echo "${sha256}  /tmp/mdbook.tar.gz" | sha256sum -c -
tar -xzf /tmp/mdbook.tar.gz -C /tmp
