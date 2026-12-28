# syntax=docker/dockerfile:1.19

# ---------- builder ----------
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS builder

WORKDIR /build/labyrinth

COPY --from=petrel --exclude=target / /build/Petrel/rust
COPY --from=catbird-atproto --exclude=target --exclude=catbird-atproto / /build/catbird-atproto

COPY . .

RUN cargo build --locked --release -p labyrinth-recovery --bin labyrinth-recovery

# ---------- runtime ----------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/labyrinth/target/release/labyrinth-recovery /usr/local/bin/labyrinth-recovery

RUN groupadd --system labyrinth \
    && useradd --system --gid labyrinth --home-dir /app --shell /usr/sbin/nologin labyrinth \
    && mkdir -p /app /var/lib/labyrinth \
    && chown -R labyrinth:labyrinth /app /var/lib/labyrinth

WORKDIR /app
EXPOSE 8082

ENV LABYRINTH_RECOVERY_BIND=0.0.0.0:8082
USER labyrinth
CMD ["labyrinth-recovery"]
