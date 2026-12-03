# attacker-lab

**Deliberately vulnerable training lab. Never expose to a network.**

This is a stub. The full README follows with the lab app.

## Requirements

- Linux.
- Docker Engine 28.0.0 or newer, with Compose v2 (`docker compose`). The lab network's
  isolation from your machine depends on an Engine 28.0.0 feature; `make up` checks the
  version and refuses to start on anything older.
- GNU Make and Python 3.

Docker Desktop on macOS and Windows is untested.

Start the lab with `make up` only, never with `docker compose up` directly. `make up` checks
the engine version and verifies, before any container starts, that the lab network has no
address on your machine; it removes the lab if that check fails. Plain `docker compose up`
skips both checks, and on an older engine the lab could reach services on your machine.

## Run

```console
make up       # http://127.0.0.1:8088/ (set LAB_PORT to change the port)
make down
make reset    # throw away all lab state and start clean
```
