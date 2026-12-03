# Deliberately vulnerable training lab. Never expose to a network.

LAB_PORT ?= 8088
export LAB_PORT

COMPOSE ?= docker compose
PYTHON ?= python3

.PHONY: up down reset logs

# 1. Docker Engine 28.0.0+ (the lab network's host isolation needs it).
# 2. The port is free. Skipped while this project's proxy is already running, so a second
#    `make up` does not trip over the lab's own port.
# 3. After start, the lab network really is isolated from the host; if not, stop the lab.
up:
	@$(PYTHON) scripts/check_docker.py engine
	@if [ -z "$$($(COMPOSE) ps --status running --quiet proxy 2>/dev/null)" ]; then \
		$(PYTHON) scripts/check_port.py "$(LAB_PORT)"; \
	fi
	@$(COMPOSE) up --detach --build --wait || { $(COMPOSE) down; exit 1; }
	@$(PYTHON) scripts/check_docker.py network || { \
		echo "Stopping the lab: its network is not isolated from this host." >&2; \
		$(COMPOSE) down; \
		exit 1; \
	}
	@echo "Lab running at http://127.0.0.1:$(LAB_PORT)/"

down:
	$(COMPOSE) down

# Removes the lab's containers and volumes, then starts again from a clean state.
reset:
	$(COMPOSE) down --volumes --remove-orphans
	$(MAKE) up

logs:
	$(COMPOSE) logs --follow
