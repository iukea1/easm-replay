.DEFAULT_GOAL := help
COMPOSE := docker compose
# TENANT comes from the command line or .env. Only compose reads it, so make and the containers always agree.
IN_TENANT = $(COMPOSE) run --rm --entrypoint sh

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  \033[36m%-10s\033[0m %s\n",$$1,$$2}'

build: ## Build all images, pulling the newest base images (incl. BBOT stable)
	$(COMPOSE) --profile cli --profile test --profile scan build --pull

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

tenant: up ## Create a customer: make tenant TENANT=acme TENANT_NAME="Acme Corp"
	$(IN_TENANT) -e TENANT_NAME admin -c 'easm-admin tenant create "$$TENANT" --name "$${TENANT_NAME:-$$TENANT}"'

invite: up ## Print a one-time link: make invite TENANT=acme EMAIL=sam@example.com ROLE=owner
	@test -n "$(EMAIL)" || (echo "usage: make invite TENANT=<tenant> EMAIL=<email> [ROLE=viewer|analyst|admin|owner]"; exit 2)
	$(IN_TENANT) -e EMAIL -e ROLE admin -c 'easm-admin invite "$$TENANT" "$$EMAIL" --role "$${ROLE:-owner}"'

demo: up ## Guided walkthrough of the replay lifecycle
	$(COMPOSE) run --rm demo

test: up ## Unit + PostgreSQL integration tests in Docker
	$(COMPOSE) run --rm test

psql: up ## Open psql on the easm database
	$(COMPOSE) exec postgres psql -U easm -d easm -c 'SET search_path=easm' -P pager=off -c '\dt'
	$(COMPOSE) exec postgres psql -U easm -d easm

scan: up ## BBOT scan of config/targets.txt -> evidence -> candidate projection
	$(IN_TENANT) admin -c 'easm-admin tenant create "$$TENANT" --if-missing'
	$(COMPOSE) --profile scan run --rm collector

promote: ## Promote a reviewed candidate: make promote TENANT=homelab P=<id>
	@test -n "$(P)" || (echo "usage: make promote TENANT=<tenant> P=<projection id>"; exit 2)
	$(IN_TENANT) easm -c 'easm --tenant "$$TENANT" promote "$$@"' promote $(P)

down: ## Stop containers (keeps data)
	$(COMPOSE) down

clean: ## Stop containers and delete the database, evidence and scan volumes
	$(COMPOSE) --profile cli --profile scan down -v

purge: ## clean, then remove this project's images (incl. the ~3 GB BBOT image)
	$(COMPOSE) --profile cli --profile test --profile scan --profile demo --profile admin down -v --rmi all --remove-orphans
	-docker image rm blacklanternsecurity/bbot:$(or $(BBOT_TAG),stable-full) postgres:16 2>/dev/null

.PHONY: help build update-bbot up migrate web tenant invite demo test scan promote psql down clean purge
