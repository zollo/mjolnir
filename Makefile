.DEFAULT_GOAL := help
TEST_DB := postgresql+asyncpg://mjolnir:mjolnir@localhost:55432/mjolnir
PYTHON ?= python

.PHONY: help init up down operator-key test lint
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

init: ## Create .env with random secrets if missing
	@test -f .env || (umask 077; sed -e "s/^POSTGRES_PASSWORD=$$/&$$(openssl rand -hex 24)/" \
		-e "s/^MJOLNIR_KEY_PASSPHRASE=$$/&$$(openssl rand -hex 32)/" .env.example > .env && echo "Created .env")

up: init ## Build and start Mjolnir
	docker compose up --build -d --wait

down: ## Stop Mjolnir (keeps its data)
	docker compose down

operator-key: ## Create a key that manages tenants
	docker compose exec -T backend python -m mjolnir.manage operator-key operator

test: ## Run the tests against a throwaway PostgreSQL
	docker run -d --rm --name mjolnir-test-pg -e POSTGRES_USER=mjolnir -e POSTGRES_PASSWORD=mjolnir \
		-p 127.0.0.1:55432:5432 postgres:16-alpine
	until docker exec mjolnir-test-pg pg_isready -q -h 127.0.0.1 -U mjolnir; do sleep 1; done
	cd backend && MJOLNIR_TEST_DATABASE_URL=$(TEST_DB) $(PYTHON) -m pytest -q; \
		status=$$?; docker stop mjolnir-test-pg >/dev/null; exit $$status

lint: ## Lint the backend
	cd backend && $(PYTHON) -m ruff check .
