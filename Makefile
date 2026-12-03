# Deliberately vulnerable training lab. Never expose to a network.

LAB_PORT ?= 8088
export LAB_PORT

COMPOSE ?= docker compose
PYTHON ?= python3

.PHONY: up down reset logs

# The port check is skipped while this project's proxy is already running, so a second
# `make up` does not trip over the lab's own port.
up:
	@if [ -z "$$($(COMPOSE) ps --status running --quiet proxy 2>/dev/null)" ]; then \
		$(PYTHON) scripts/check_port.py "$(LAB_PORT)"; \
	fi
	$(COMPOSE) up --detach --build --wait
	@echo "Lab running at http://127.0.0.1:$(LAB_PORT)/"

down:
	$(COMPOSE) down

# Removes the lab's containers and volumes, then starts again from a clean state.
reset:
	$(COMPOSE) down --volumes --remove-orphans
	$(MAKE) up

logs:
	$(COMPOSE) logs --follow
