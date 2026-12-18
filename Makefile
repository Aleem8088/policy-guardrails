# Tools are taken from PATH. Override if they live elsewhere, e.g.
#   make test OPA=.tools/opa CONFTEST=.tools/conftest
OPA ?= opa
REGAL ?= regal
CONFTEST ?= conftest
PYTHON ?= python3
# CI fails if Rego line coverage from `opa test --coverage` drops below this.
COVERAGE_THRESHOLD ?= 95

.DEFAULT_GOAL := help
.PHONY: help test test-rego coverage test-python lint lint-rego lint-python fmt catalog catalog-check check-examples waivers tools

help: ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

test: test-rego coverage test-python check-examples ## run every test

test-rego: ## opa unit tests for every rule
	$(OPA) test policy

coverage: ## enforce the Rego coverage threshold
	@mkdir -p out
	$(OPA) test policy --coverage --threshold $(COVERAGE_THRESHOLD) > out/coverage.json || \
		{ echo "Rego coverage is below $(COVERAGE_THRESHOLD)%"; $(PYTHON) scripts/coverage_report.py out/coverage.json; exit 1; }
	@$(PYTHON) scripts/coverage_report.py out/coverage.json

test-python: ## pytest for the wrapper CLI (integration tests use conftest/opa from .tools/ or PATH)
	$(PYTHON) -m pytest

lint: lint-rego lint-python ## all linters

lint-rego: ## opa fmt, opa check --strict, regal lint
	$(OPA) fmt --list --fail policy
	$(OPA) check --strict policy
	$(REGAL) lint policy

lint-python: ## ruff lint and format check
	$(PYTHON) -m ruff check scripts tests
	$(PYTHON) -m ruff format --check scripts tests

fmt: ## format Rego and Python in place
	$(OPA) fmt --write policy
	$(PYTHON) -m ruff format scripts tests

catalog: ## regenerate docs/catalog.md from rule metadata
	$(PYTHON) scripts/guardrails.py catalog --opa $(OPA)

catalog-check: ## fail if docs/catalog.md is stale
	$(PYTHON) scripts/guardrails.py catalog --check --opa $(OPA)

check-examples: ## good examples must pass, bad examples must fail
	$(PYTHON) scripts/guardrails.py check --conftest $(CONFTEST) examples/kubernetes/good examples/terraform/good examples/docker/good examples/github-actions/good
	@for dir in kubernetes terraform docker github-actions; do \
		rc=0; $(PYTHON) scripts/guardrails.py check --conftest $(CONFTEST) examples/$$dir/bad > /dev/null || rc=$$?; \
		if [ $$rc -ne 1 ]; then echo "expected examples/$$dir/bad to exit 1, got $$rc"; exit 1; fi; \
		echo "examples/$$dir/bad fails as expected"; \
	done

waivers: ## audit data/waivers.yaml
	$(PYTHON) scripts/guardrails.py waivers --strict --opa $(OPA)

tools: ## install conftest into .tools/ (checksum-verified)
	bash scripts/install-conftest.sh .tools
