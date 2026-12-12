# Short names for the commands contributors run most. Each target runs
# the same command as CI or the script named in its comment. Run `make`
# for the list.

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

TSC := web/node_modules/.bin/tsc
FUZZ_SECONDS ?= 60
PREVIEW_PORT ?= 8740

.PHONY: help setup check fmt fmt-check clippy test web web-test gen-ts \
	gen-ts-check deps-check fuzz demo demo-reset demo-stop demo-e2e \
	devstack devstack-e2e preview preview-stop

help: ## List the targets
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN { FS = ":.*## " } { printf "  %-14s %s\n", $$1, $$2 }'

setup: ## Install the pinned npm packages in web/ and e2e/
	cd web && npm ci --ignore-scripts --no-audit --no-fund
	cd e2e && npm ci --ignore-scripts --no-audit --no-fund

check: fmt-check clippy gen-ts-check deps-check web-test ## Run the fast CI checks
	@echo "check: passed"

fmt: ## Format the Rust workspace
	cargo fmt --all

fmt-check: ## Check Rust formatting, as CI does
	cargo fmt --all -- --check

clippy: ## Lint the workspace with warnings as errors
	cargo clippy --workspace --all-targets --locked -- -D warnings

test: ## Run the Rust workspace tests
	cargo test --workspace --locked

web: ## Compile the web pages and tests with tsc
	$(TSC) -p web/tsconfig.json
	$(TSC) -b web/src/sign
	$(TSC) -p web/build
	$(TSC) -p web/test/conformance
	$(TSC) -p web/test

web-test: web ## Run the in-house web tests
	node web/dist/test-build/test/runner.js

gen-ts: ## Regenerate web/src/gen/api.ts from the operation registry
	cargo run --locked -p gen-ts

gen-ts-check: ## Check web/src/gen/api.ts is up to date
	cargo run --locked -p gen-ts -- --check

deps-check: ## Check the dependency allowlist
	cargo run --locked -p deps-check -- --root .

fuzz: ## Run every fuzz target for FUZZ_SECONDS each (default 60)
	tools/fuzz-all.sh $(FUZZ_SECONDS)

demo: ## Build and start the demo cell with its default stage
	tools/demo/run.sh start

demo-reset: ## Reset the demo to a fresh cell
	tools/demo/run.sh reset

demo-stop: ## Stop the demo cell
	tools/demo/run.sh stop

demo-e2e: ## Run the Playwright demo project
	tools/demo/run.sh e2e

preview: ## Serve the pages on PREVIEW_PORT (default 8740) until Ctrl-C
	FSTP_SCREENS_PORT=$(PREVIEW_PORT) tools/screens/serve.sh

preview-stop: ## Stop a preview started in another terminal
	pkill -f -- "fstp-e2e-cell --port $(PREVIEW_PORT) --web" || echo "preview-stop: no preview on $(PREVIEW_PORT)"

devstack: ## Start the local stack with PostgreSQL, vault, witness and edge
	tools/devstack/run.sh

devstack-e2e: ## Run the Playwright tests against the devstack
	tools/devstack/run.sh e2e
