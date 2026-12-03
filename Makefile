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

.PHONY: up down reset logs steal-db mail admin-password a03-audit a09-log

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

# The admin's password, made at random when the database was created (or LAB_ADMIN_PASSWORD
# if you set one). The app wrote it to /data/admin-password, readable only by the app user;
# this prints it from the running app container and changes nothing.
admin-password:
	@docker compose exec -T app cat /data/admin-password || { \
		echo "Could not read the admin password. Is the lab running? Start it with \`make up\`." >&2; \
		exit 1; \
	}

# For the A03 exercise: audit exercises/a03/pyproject.toml, a dependency list that is never
# installed, and write a CycloneDX SBOM of it to build/a03/sbom.cdx.json. The pins are read
# as they are (--no-deps --disable-pip): nothing is downloaded or installed, and the only
# network traffic is pip-audit's advisory lookups. --strict fails on any dependency it
# cannot audit. pip-audit exits 1 both for "advisories found" and for its own failures, so
# the exit code decides nothing: scripts/a03_audit.py checks the report and the SBOM it
# wrote (both present, every pin audited, advisories listed), prints the advisories, and
# fails the target if the evidence is not there.
A03_DIR := exercises/a03
A03_OUT := build/a03
A03_PIP_AUDIT = uv run pip-audit --strict --no-deps --disable-pip --progress-spinner off \
	-r $(A03_OUT)/pins.txt
a03-audit:
	@rm -rf $(A03_OUT) && mkdir -p $(A03_OUT)
	@uv run python -m scripts.a03_audit pins $(A03_DIR)/pyproject.toml > $(A03_OUT)/pins.txt
	@$(A03_PIP_AUDIT) --format json --aliases on --output $(A03_OUT)/audit.json || true
	@$(A03_PIP_AUDIT) --format cyclonedx-json --output $(A03_OUT)/sbom.cdx.json || true
	@uv run python -m scripts.a03_audit check $(A03_OUT)/pins.txt $(A03_OUT)/audit.json \
		$(A03_OUT)/sbom.cdx.json

# For the a09-logging exercise: replay harmless versions of three earlier attacks against
# the running lab (a failed sign-in, an ordinary user refused the admin page, the admin
# opening it), then save the app container's log to build/a09/app.log for
# exploits/a09-logging.py to read. Like steal-db, it reads from the running container and
# changes nothing in it but the requests the replay sends.
A09_OUT := build/a09
a09-log:
	@rm -rf $(A09_OUT) && mkdir -p $(A09_OUT)
	@uv run exploits/a09-logging.py --replay --state $(A09_OUT)/replay.json
	@docker compose logs --no-log-prefix app > $(A09_OUT)/app.log || { \
		echo "Could not read the app's log. Is the lab running? Start it with \`make up\`." >&2; \
		exit 1; \
	}
	@echo "Replayed the attacks and saved the app's log to $(A09_OUT)/app.log"
