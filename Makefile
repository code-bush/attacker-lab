# Deliberately vulnerable training lab. Never expose to a network.
#
# Always start the lab with `make up`; the header of compose.yaml says why.

LAB_PORT ?= 8088
export LAB_PORT

# Not overridable: the network check inspects what `docker compose` creates, so both must
# be the same command reading the same project (COMPOSE_PROJECT_NAME, if set).
COMPOSE := docker compose
PYTHON ?= python3

.PHONY: up down reset logs

# 1. Docker Engine 28.0.0+ (the lab network's host isolation needs it).
# 2. The port is free. Skipped while this project's proxy is already running, so a second
#    `make up` does not trip over the lab's own port.
# 3. Create the networks and containers without starting anything, then verify the lab
#    network has no address on this host. Only then start, which publishes the port.
#    Any failure removes the lab.
up:
	@$(PYTHON) scripts/check_docker.py engine
	@if [ -z "$$($(COMPOSE) ps --status running --quiet proxy 2>/dev/null)" ]; then \
		$(PYTHON) scripts/check_port.py "$(LAB_PORT)"; \
	fi
	@$(COMPOSE) create --build || { $(COMPOSE) down; exit 1; }
	@$(PYTHON) scripts/check_docker.py network || { \
		echo "Removing the lab: its network is not isolated from this host." >&2; \
		$(COMPOSE) down; \
		exit 1; \
	}
	@$(COMPOSE) up --detach --wait || { $(COMPOSE) down; exit 1; }
	@echo "Lab running at http://127.0.0.1:$(LAB_PORT)/"

down:
	$(COMPOSE) down

# Removes the lab's containers and volumes, then starts again from a clean state.
reset:
	$(COMPOSE) down --volumes --remove-orphans
	$(MAKE) up

logs:
	$(COMPOSE) logs --follow
