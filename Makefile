.DEFAULT_GOAL := help
COMPOSE := docker compose
COMPOSE_TEST := docker compose -f compose.test.yaml
# TENANT comes from the command line or .env. Only compose reads it, so make and the containers always agree.
IN_TENANT = $(COMPOSE) run --rm --entrypoint sh

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  \033[36m%-12s\033[0m %s\n",$$1,$$2}'

build: ## Build all images, pulling the newest base images (incl. BBOT stable)
	$(COMPOSE) --profile cli --profile scan --profile worker build --pull

update-bbot: ## Rebuild the collector on the newest BBOT stable-full release
	$(COMPOSE) --profile scan build --pull collector
	$(COMPOSE) --profile scan run --rm --no-deps --entrypoint bbot collector --version

up: ## Start PostgreSQL and apply new migrations
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) run --rm migrate

migrate: up ## The same as up

web: up ## Start the accounts and inventory API
	$(COMPOSE) up -d --wait web
	@echo "listening on http://$$($(COMPOSE) port web 8080)"

start: web ## Start everything: the web service, the worker and the scanner
	$(COMPOSE) --profile worker up -d --wait worker scanner

tenant: up ## Create a customer: make tenant TENANT=acme TENANT_NAME="Acme Corp"
	$(IN_TENANT) -e TENANT_NAME admin -c 'easm-admin tenant create "$$TENANT" --name "$${TENANT_NAME:-$$TENANT}"'

invite: up ## Print a one-time link: make invite TENANT=acme EMAIL=sam@example.com ROLE=owner
	@test -n "$(EMAIL)" || (echo "usage: make invite TENANT=<tenant> EMAIL=<email> [ROLE=viewer|analyst|admin|owner]"; exit 2)
	$(IN_TENANT) -e EMAIL -e ROLE admin -c 'easm-admin invite "$$TENANT" "$$EMAIL" --role "$${ROLE:-owner}"'

demo: up ## Guided walkthrough of the replay lifecycle
	$(COMPOSE) run --rm demo

# All cores for all tests; one process for a few, which starts sooner and shows prints and debuggers.
test: ## All tests, or some: make test T=tests/test_web.py ARGS="-k viewer". Starts its own database
	@if command -v uv >/dev/null; then uv run --locked --extra test pytest $(or $(T),-n auto) $(ARGS); \
	else echo "uv is not installed, so this runs in Docker (https://docs.astral.sh/uv/)"; $(MAKE) test-docker; fi

test-again: ## Only the tests that failed the last time
	uv run --locked --extra test pytest --last-failed --last-failed-no-failures none $(ARGS)

test-docker: ## All tests inside the image that we ship
	$(COMPOSE_TEST) run --rm --build test $(T) $(ARGS)

test-stop: ## Stop the database server of the tests, which all worktrees share, and forget its data
	$(COMPOSE_TEST) --profile test down

lint: ## Find mistakes such as names that don't exist, in a second
	uv run --locked --extra test ruff check

psql: up ## Open psql on the easm database
	$(COMPOSE) exec postgres psql -U easm -d easm -c 'SET search_path=easm' -P pager=off -c '\dt'
	$(COMPOSE) exec postgres psql -U easm -d easm

scan: up ## Scan a target and follow it: make scan TENANT=acme TARGET=web [PROFILE=standard] [EMAIL=sam@example.com]
	@test -n "$(TARGET)" || (echo "usage: make scan TENANT=<tenant> TARGET=<target> [PROFILE=passive|standard|full] [EMAIL=<who asks>] [CONFIRM=<target>, for full]"; exit 2)
	$(COMPOSE) --profile worker up -d --wait worker scanner
	$(IN_TENANT) -e TARGET -e PROFILE -e EMAIL -e CONFIRM admin -c 'exec python /app/scripts/scan.py'

coverage: up ## Compare scans with a list of known hosts: make coverage TENANT=acme TARGET=web KNOWN=private/known.jsonl [RUN=<scan>]
	@test -n "$(TARGET)" && test -n "$(KNOWN)" || (echo "usage: make coverage TENANT=<tenant> TARGET=<target> KNOWN=<file> [RUN=<scan>]"; exit 2)
	$(COMPOSE) run --rm -T -e TARGET -e RUN --entrypoint python easm /app/scripts/coverage.py - < "$(KNOWN)"

collect: up ## BBOT scan of config/targets.txt -> evidence -> candidate projection, without a target
	$(IN_TENANT) admin -c 'easm-admin tenant create "$$TENANT" --if-missing'
	$(COMPOSE) --profile scan run --rm collector

test-scanner: ## Gate, scanner and checks against the real BBOT, without a network
	$(COMPOSE) --profile worker build scanner
	docker run --rm --platform linux/amd64 --network none -v "$(CURDIR)/src:/src:ro" -v "$(CURDIR)/tests:/tests:ro" \
	  -e PYTHONPATH=/src -w /tests --entrypoint python easm-replay-scanner:local -W ignore -m unittest discover -s /tests -p 'test_scan_*.py'

lab: ## End to end: real scans of a throwaway lab in a network without a way out
	tests/lab.sh

promote: ## Promote a reviewed candidate: make promote TENANT=homelab P=<id>
	@test -n "$(P)" || (echo "usage: make promote TENANT=<tenant> P=<projection id>"; exit 2)
	$(IN_TENANT) easm -c 'easm --tenant "$$TENANT" promote "$$@"' promote $(P)

down: ## Stop containers (keeps data)
	$(COMPOSE) --profile worker down

clean: ## Stop containers and delete the database, evidence, scan and spool volumes
	$(COMPOSE) --profile cli --profile scan --profile worker down -v

purge: ## clean, then remove this project's images (incl. the ~3 GB BBOT image)
	$(COMPOSE) --profile cli --profile scan --profile worker --profile demo --profile admin down -v --rmi all --remove-orphans
	-docker image rm blacklanternsecurity/bbot:3.1.1-full blacklanternsecurity/bbot:$(or $(BBOT_TAG),stable-full) postgres:16-trixie easm-replay:test 2>/dev/null

.PHONY: help build update-bbot up migrate web start tenant invite demo test test-again test-docker test-stop lint test-scanner lab scan coverage collect promote psql down clean purge
