# python:3.13.18-slim-trixie, image built 2026-11-05. Multi-arch index (linux/amd64 and
# linux/arm64 among others). Keep in step with metadata/Dockerfile.
FROM python:3.13.18-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv
COPY server.py ./

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=2s --timeout=2s --retries=15 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=1)"]
CMD ["python", "server.py"]
