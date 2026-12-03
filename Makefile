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

.PHONY: up down reset logs steal-db mail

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

# Removes the lab's containers and volumes, then starts again from a clean state: the
# database and the mailbox (mailbox.db, on the same volume) both start empty of anything
# but the seed. A copy taken with `make steal-db` belongs to the database that is thrown
# away, so it goes too: take a new one with `make steal-db`.
reset:
	rm -rf stolen
	docker compose down --volumes --remove-orphans
	$(MAKE) up

logs:
	docker compose logs --follow

# For the a04-password-hashing exercise: "a copy of the database leaked". Copies the
# database file out of the running app container to stolen/lab.db on this machine. Only
# lab.db: the mailbox stands for the users' inboxes, which did not leak with it.
# `docker compose cp` reads from the container and writes nothing into it; the lab's
# containers, network and published port are left as they are.
steal-db:
	@mkdir -p stolen
	@docker compose cp app:/data/lab.db stolen/lab.db || { \
		echo "Could not copy the database. Is the lab running? Start it with \`make up\`." >&2; \
		exit 1; \
	}
	@echo "Copied the lab's database to stolen/lab.db"

# The lab sends no email. Prints the mailbox, where password reset links land: the app
# container opens /data/mailbox.db read-only and prints every message. Like steal-db, it
# only reads from the running container.
mail: export MAIL_SCRIPT = import sys; from app import mailbox; sys.exit(mailbox.main(sys.argv))
mail:
	@docker compose exec -T app python -c "$$MAIL_SCRIPT" /data/mailbox.db || { \
		echo "Could not read the mailbox. Is the lab running? Start it with \`make up\`." >&2; \
		exit 1; \
	}
