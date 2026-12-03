# Built from the repository root (compose.yaml sets the context), so the image installs
# exactly what uv.lock pins.
#
# python:3.13.18-slim-trixie, image built 2026-11-05. Multi-arch index (linux/amd64 and
# linux/arm64 among others). Keep in step with metadata/Dockerfile.
FROM python:3.13.18-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_PROJECT_ENVIRONMENT=/srv/.venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    PATH=/srv/.venv/bin:$PATH

WORKDIR /srv

# The app's dependencies only (not the exploit or dev groups), with the hashes in uv.lock.
# uv is mounted for this one step from its official image (uv 0.13.9, released
# 2026-11-17), pinned by digest, and is not left in the image. Network is needed here,
# at build time, and never at run time.
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d,source=/uv,target=/bin/uv \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync --locked --no-default-groups --no-install-project

COPY app/ ./app/

# The database lives on a named volume mounted here. A new volume takes this directory's
# owner, so the non-root user can write to it while the root filesystem stays read-only.
RUN mkdir /data && chown 10001:10001 /data

ENV LAB_PORT=8088 \
    LAB_DATABASE=/data/lab.db
USER 10001:10001
EXPOSE 8000
# The app refuses any Host but the lab's own, so the probe sends that Host.
HEALTHCHECK --interval=2s --timeout=2s --retries=15 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/healthz', headers={'Host': '127.0.0.1:' + os.environ['LAB_PORT']}), timeout=1)"]
# All interfaces of the container's own network namespace, which sits only on the internal
# lab network; only the proxy publishes a port, on 127.0.0.1.
# Waitress 3 deletes X-Forwarded-* headers unless it is told to trust a proxy. It passes
# them through here, and the app's ProxyFix (app/__init__.py) trusts exactly one hop: the
# X-Forwarded-For entry Caddy adds, the reader's address.
CMD ["waitress-serve", "--listen=0.0.0.0:8000", "--no-clear-untrusted-proxy-headers", "--call", "app:create_app"]
