.PHONY: help install keys dev test test-web test-ui test-server lint audit content pictures feeds seed up down logs clean

help:
	@grep -E '^[a-z-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

install: ## create a venv and install backend dependencies
	cd backend && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt

keys: ## put a fresh ENCRYPTION_KEY in .env, once (an existing key is never replaced)
	@touch .env
	@if grep -q '^ENCRYPTION_KEY=..*' .env; then echo "ENCRYPTION_KEY is already set in .env"; \
	else key="$$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')"; \
	  if grep -q '^ENCRYPTION_KEY=$$' .env; then \
	    sed "s|^ENCRYPTION_KEY=$$|ENCRYPTION_KEY=$$key|" .env > .env.tmp && cat .env.tmp > .env && rm .env.tmp; \
	  else printf 'ENCRYPTION_KEY=%s\n' "$$key" >> .env; fi; \
	  echo "ENCRYPTION_KEY written to .env. Keep a copy somewhere safe: backups cannot be read without it."; fi

dev: ## run the API with reload on :8000
	cd backend && .venv/bin/uvicorn app.main:app --reload --port 8000

test: ## run the test suite
	cd backend && .venv/bin/pytest -q -n auto --dist loadfile

test-web: ## engine parity + design-system guards (needs node >= 18)
	node --test web/tests/*.test.mjs

test-ui: ## browser security + UX tests (needs playwright; serve web/ on :8123 first)
	node web/tests/ui.spec.mjs
	node web/tests/suite.spec.mjs
	node web/tests/mobile.spec.mjs
	node web/tests/security.spec.mjs
	node web/tests/siem.spec.mjs
	node web/tests/devices.spec.mjs   # AXE=…/axe.min.js adds the accessibility audit, BROWSER=firefox|webkit another engine

test-server: ## the console against a real, new server on SQLite (needs playwright)
	@rm -f /tmp/intelpulse-server-spec.db
	@cd backend && export ENCRYPTION_KEY="$$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')" \
	  DATABASE_URL=sqlite+aiosqlite:////tmp/intelpulse-server-spec.db && \
	  { .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8124 > /tmp/intelpulse-server-spec.log 2>&1 & echo $$! > /tmp/intelpulse-server-spec.pid; } && \
	  for i in $$(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:8124/api/health && break; sleep 1; done && \
	  code="$$(.venv/bin/python -m app.cli setup-code | tail -1)" && cd .. && \
	  INTELPULSE_SETUP_CODE="$$code" INTELPULSE_SERVER_URL=http://127.0.0.1:8124/ node web/tests/server.spec.mjs; \
	  status=$$?; kill "$$(cat /tmp/intelpulse-server-spec.pid)"; exit $$status

lint: ## ruff check
	cd backend && .venv/bin/ruff check app tests ../scripts

audit: ## check dependencies against the vulnerability database
	cd backend && .venv/bin/pip-audit -r requirements.txt

content: ## hand the server's detection content, and its answers, to the browser engine
	backend/.venv/bin/python scripts/build_content.py
	backend/.venv/bin/python scripts/build_siem_fixtures.py

pictures: ## take every picture the documents show, from the demo (needs playwright and ffmpeg)
	node scripts/screenshots.mjs
	node scripts/readme-art.mjs

feeds: ## import every offline dataset (needs internet)
	cd backend && .venv/bin/python -m app.cli feeds --all

seed: ## load the bundled sample feed so an offline demo has hits
	cd backend && .venv/bin/python -m app.cli seed

up: ## docker compose up
	docker compose up --build -d

down: ## docker compose down
	docker compose down

logs: ## follow api + worker logs
	docker compose logs -f api worker

clean: ## remove local databases and caches
	rm -f backend/data/*.db
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
