PY := .venv/bin/python

.PHONY: setup scanner frontend run test test-python test-go lint bench

setup: .venv/ready scanner frontend

.venv/ready: requirements.txt requirements-dev.txt
	if command -v uv >/dev/null; then uv venv --allow-existing --python 3.12 .venv && uv pip install --python $(PY) -r requirements-dev.txt; \
	else python3.12 -m venv .venv && $(PY) -m pip install -r requirements-dev.txt; fi
	touch $@

scanner:
	cd scanner && go build -p 3 -o ../bin/cloudshield-iac ./cmd/cloudshield-iac

frontend:
	cd frontend && npm ci --no-audit --no-fund && npm run build

run:
	cd backend && ../$(PY) -m cloudshield

test: lint test-python test-go

test-python: scanner
	$(PY) -m pytest

test-go:
	cd scanner && go vet ./... && go test -race -p 3 ./...

lint:
	$(PY) -m ruff check backend tests
	cd frontend && npm run check

bench:
	cd backend && ../$(PY) -m cloudshield.bench --resources 10000 --runs 5
