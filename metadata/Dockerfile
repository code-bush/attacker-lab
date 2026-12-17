# python:3.13.18-slim-trixie, image built 2026-11-05. Multi-arch index (linux/amd64 and
# linux/arm64 among others). Keep in step with app/Dockerfile.
FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv
COPY server.py ./

USER 10002:10002
EXPOSE 80
HEALTHCHECK --interval=2s --timeout=2s --retries=15 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:80/healthz', timeout=1)"]
CMD ["python", "server.py"]
