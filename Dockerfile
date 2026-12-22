FROM debian:bookworm-slim AS base
RUN apt-get update && apt-get install -y --no-install-recommends git python3 \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system user.name agent && git config --system user.email agent@sandbox \
 && git config --system init.defaultBranch main

FROM rust:1-slim-bookworm AS dev
RUN apt-get update && apt-get install -y --no-install-recommends python3-dev python3-venv && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /venv && /venv/bin/pip install -q maturin pytest docker inspect-ai
ENV PATH=/venv/bin:$PATH VIRTUAL_ENV=/venv CARGO_TARGET_DIR=/target
COPY --from=base / /images/base
WORKDIR /work
ENTRYPOINT ["/work/entrypoint.sh"]
