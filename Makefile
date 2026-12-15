# whois-rs: whois client with RDAP lookups and referral following.
# Run `make` (or `make help`) to list targets.

CARGO ?= cargo
NAME ?= whois-rs
ASSETS ?= target/dist
# Set TARGET (e.g. x86_64-unknown-linux-musl) to build and package a static
# binary for that target instead of the host one.
TARGET ?=
# cargo's target directory, if CARGO_TARGET_DIR moves it.
TARGET_DIR ?= $(or $(CARGO_TARGET_DIR),target)

ifeq ($(TARGET),)
BIN := $(TARGET_DIR)/release/$(NAME)
TARGET_FLAG :=
else
BIN := $(TARGET_DIR)/$(TARGET)/release/$(NAME)
TARGET_FLAG := --target $(TARGET)
endif

.DEFAULT_GOAL := help
.PHONY: help build install assets test e2e live cov fmt fmt-check lint check compare deb rpm clean

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the release binary (honours TARGET)
	$(CARGO) build --release --locked $(TARGET_FLAG)

install: ## Install whois-rs with cargo
	$(CARGO) install --path . --locked

assets: build ## Generate the man page and shell completions
	mkdir -p $(ASSETS)
	$(BIN) --man > $(ASSETS)/$(NAME).1
	$(BIN) --completions bash > $(ASSETS)/$(NAME).bash
	$(BIN) --completions zsh > $(ASSETS)/_$(NAME)
	$(BIN) --completions fish > $(ASSETS)/$(NAME).fish

test: ## Run the unit and integration tests
	$(CARGO) test --locked

e2e: ## Run the end-to-end tests against local mock servers
	$(CARGO) test --locked --test e2e

live: ## Run the tests that ask real registries (a few queries)
	$(CARGO) test --locked --test live -- --ignored --test-threads 1

cov: ## Show line coverage (needs cargo-llvm-cov)
	$(CARGO) llvm-cov --locked --summary-only

fmt: ## Format the code
	$(CARGO) fmt --all

fmt-check: ## Check formatting
	$(CARGO) fmt --all -- --check

lint: ## Run clippy with warnings as errors
	$(CARGO) clippy --all-targets --locked -- -D warnings

check: fmt-check lint test ## Run everything CI runs

compare: build ## Compare answers with /usr/bin/whois (asks real servers)
	bash scripts/compare.sh

deb: assets ## Build the .deb package (honours TARGET)
	$(CARGO) deb --no-build --locked $(TARGET_FLAG)

rpm: assets ## Build the .rpm package (honours TARGET)
	$(CARGO) generate-rpm $(TARGET_FLAG)

clean: ## Remove build output
	$(CARGO) clean
