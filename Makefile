# Deliberately vulnerable training lab. Never expose to a network.
#
# Always start the lab with `make up`; the header of compose.yaml says why.

LAB_PORT ?= 8088
export LAB_PORT

# `docker compose` is written out in every recipe, never through a variable, so it cannot
# be overridden from the command line or the environment: the network check inspects the
# project `docker compose` resolves (compose.yaml's name, or COMPOSE_PROJECT_NAME if set),
# and it must be the same project that gets started.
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
	@if [ -z "$$(docker compose ps --status running --quiet proxy 2>/dev/null)" ]; then \
		$(PYTHON) scripts/check_port.py "$(LAB_PORT)"; \
	fi
	@docker compose create --build || { docker compose down; exit 1; }
	@$(PYTHON) scripts/check_docker.py network || { \
		echo "Removing the lab: its network is not isolated from this host." >&2; \
		docker compose down; \
		exit 1; \
	}
	@docker compose up --detach --wait || { docker compose down; exit 1; }
	@echo "Lab running at http://127.0.0.1:$(LAB_PORT)/"

down:
	docker compose down

# Removes the lab's containers and volumes, then starts again from a clean state.
reset:
	docker compose down --volumes --remove-orphans
	$(MAKE) up

logs:
	docker compose logs --follow
