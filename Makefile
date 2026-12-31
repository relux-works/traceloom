.PHONY: help spec-sync build lint test deny bench leak-scan

-include Makefile.local

help:
	@echo "Targets:"
	@echo "  make spec-sync   - Run configured SPEC_SYNC_CMD (override via env or gitignored Makefile.local)"
	@echo "  make build       - Build release traceloom-server and traceloom CLI binaries"
	@echo "  make lint        - Run rustfmt check and strict Clippy (-D warnings)"
	@echo "  make test        - Run full workspace unit, integration, and conformance vector tests"
	@echo "  make deny        - Run cargo deny supply-chain & license checks"
	@echo "  make bench       - Run reproducible 500 events/s 110s capacity benchmark"
	@echo "  make leak-scan   - Verify zero un-allowlisted terms in tracked public files"

spec-sync:
	@if [ -z "$(SPEC_SYNC_CMD)" ]; then \
		echo "error: SPEC_SYNC_CMD is not set (define in environment or gitignored Makefile.local)" >&2; \
		exit 2; \
	fi
	@$(SPEC_SYNC_CMD)

build:
	cargo build --locked --release --bin traceloom-server --bin traceloom

lint:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings

test:
	cargo nextest run --locked

deny:
	cargo deny --locked check

bench:
	cargo run --locked --release --bin traceloom-bench

export LEAK_PATTERN_LITERAL := $(value LEAK_PATTERN)

leak-scan:
	@if [ -z "$$LEAK_PATTERN_LITERAL" ]; then \
		echo "error: LEAK_PATTERN is not set (refusing to pass empty hygiene scan)" >&2; \
		exit 2; \
	fi
	@git grep -inE -e "$$LEAK_PATTERN_LITERAL" -- ':!AGENTS.md'; status=$$?; \
	if [ "$$status" -eq 1 ]; then \
		echo "OK: all tracked public files passed hygiene scan"; \
	elif [ "$$status" -eq 0 ]; then \
		echo "FAIL: prohibited pattern matched in tracked public files" >&2; \
		exit 1; \
	else \
		echo "error: git grep failed with status $$status" >&2; \
		exit "$$status"; \
	fi
