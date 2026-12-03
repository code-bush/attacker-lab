# caddy:2.11.9-alpine (Caddy v2.11.9), image built 2026-11-05. Multi-arch index
# (linux/amd64 and linux/arm64 among others).
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

# Baked in rather than bind-mounted: the lab mounts nothing from the host.
COPY Caddyfile /etc/caddy/Caddyfile

ENV LAB_PORT=8088
USER 10003:10003
EXPOSE 8080
# The app answers only the lab's own Host (127.0.0.1:<LAB_PORT>), so the probe sends it.
HEALTHCHECK --interval=2s --timeout=2s --retries=15 \
    CMD wget -q -O /dev/null --header "Host: 127.0.0.1:${LAB_PORT}" http://127.0.0.1:8080/healthz
