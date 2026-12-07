.DEFAULT_GOAL := help
COMPOSE := docker compose

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  \033[36m%-10s\033[0m %s\n",$$1,$$2}'

build: ## Build all images, pulling the newest base images (incl. BBOT stable)
	$(COMPOSE) --profile cli --profile test --profile scan build --pull

update-bbot: ## Rebuild the collector on the newest BBOT stable-full release
	$(COMPOSE) --profile scan build --pull collector
	$(COMPOSE) --profile scan run --rm --no-deps --entrypoint bbot collector --version

up: ## Start PostgreSQL (schema applied on first start)
	$(COMPOSE) up -d --wait postgres

demo: up ## Guided walkthrough of the replay lifecycle
	$(COMPOSE) run --rm demo

test: up ## Unit + PostgreSQL integration tests in Docker
	$(COMPOSE) run --rm test

psql: up ## Open psql on the easm database
	$(COMPOSE) exec postgres psql -U easm -d easm -c 'SET search_path=easm' -P pager=off -c '\dt'
	$(COMPOSE) exec postgres psql -U easm -d easm

scan: up ## BBOT scan of config/targets.txt -> evidence -> candidate projection
	$(COMPOSE) --profile scan run --rm collector

promote: ## Promote a reviewed candidate: make promote TENANT=homelab P=<id>
	@test -n "$(P)" || (echo "usage: make promote TENANT=<tenant> P=<projection id>"; exit 2)
	$(COMPOSE) run --rm easm --tenant $(or $(TENANT),homelab) promote $(P)

down: ## Stop containers (keeps data)
	$(COMPOSE) down

clean: ## Stop containers and delete the database and evidence volumes
	$(COMPOSE) down -v

purge: ## clean, then remove this project's images (incl. the ~3 GB BBOT image)
	$(COMPOSE) --profile cli --profile test --profile scan --profile demo down -v --rmi all --remove-orphans
	-docker image rm blacklanternsecurity/bbot:$(or $(BBOT_TAG),stable-full) postgres:16 2>/dev/null

.PHONY: help build update-bbot up demo test scan promote psql down clean purge
