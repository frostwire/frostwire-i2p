# Created by Angel Leon (@gubatron)
# Makefile of frostwire-i2p. `make gates` is what CI runs; every CI step is one of these targets.
.PHONY: help fmt fmt-check clippy test doc doc-examples msrv deny min-versions coverage gates release fuzz-build fuzz-targets fuzz-replay fuzz fuzz-cmin fuzz-clean package-check live load clean-coverage

default: help
CARGO_CMD=/usr/bin/env cargo
MSRV?=1.100
FUZZ_SECONDS?=60
# No `unsafe` here, so AddressSanitizer would only slow the fuzzers down.
# Without --target, a prebuilt cargo-fuzz on Linux builds for the musl target it was made for itself.
FUZZ_FLAGS=-s none --target $(shell rustc -vV | sed -n 's/^host: //p')
# Ratchet: at least 2 points below what CI measures on Linux. Only ever raise these (docs/ENGINEERING.md).
COVERAGE_LINES?=93
COVERAGE_FUNCTIONS?=93
COVERAGE_REGIONS?=90
COVERAGE_DIR=target/coverage
# The modules that are not `#[doc(hidden)]`.
PUBLIC_API=src/router.rs src/error.rs src/clock.rs src/encoding.rs src/data/mod.rs src/data/identity.rs
# The crate page and the public modules: each opens with a guide and an example.
PUBLIC_MODULES=src/lib.rs src/clock.rs src/encoding.rs src/data/mod.rs
LIVE_DIR?=$(HOME)/.cache/frostwire-i2p-live
HOSTS?=udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p

help: ## List the targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

fmt: ## Format the sources
	$(CARGO_CMD) fmt

fmt-check: ## Fail if anything is unformatted
	$(CARGO_CMD) fmt --check

clippy: ## Pedantic lints; any warning fails
	$(CARGO_CMD) clippy --all-targets --locked -- -D warnings

test: ## All tests and doc examples; none of them uses the internet
	$(CARGO_CMD) test --locked

load: ## Processor time of a router with 1000 links and 470 tunnels, a minute (LOAD_SSU2, LOAD_NTCP2, LOAD_TUNNELS, LOAD_SECONDS, LOAD_RATES, LOAD_SAMPLE)
	CARGO_PROFILE_RELEASE_DEBUG=line-tables-only $(CARGO_CMD) test --release --locked --test test_load -- --ignored --nocapture

doc: ## Build the docs; broken links and missing docs fail
	RUSTDOCFLAGS="-D warnings" $(CARGO_CMD) doc --no-deps --locked

doc-coverage: ## Fail unless every public item is documented (the number docs.frostwire.com shows)
	rm -f target/doc-coverage/doc/i2p.json
	RUSTC_BOOTSTRAP=1 $(CARGO_CMD) rustdoc --lib --locked --target-dir target/doc-coverage -- -Z unstable-options --show-coverage --output-format json
	python3 scripts/check_doc_coverage.py target/doc-coverage/doc/i2p.json

doc-examples: ## Fail if a public item of the supported API has no compiled example
	python3 scripts/check_doc_examples.py $(PUBLIC_API) --modules $(PUBLIC_MODULES)

msrv: ## Type-check on the minimum supported Rust version
	$(CARGO_CMD) +$(MSRV) check --all-targets --locked

deny: ## Advisories, licences, bans and sources (deny.toml); advisories and sources of fuzz/ too
	cargo deny --locked check
	cargo deny --manifest-path fuzz/Cargo.toml --locked check advisories sources

min-versions: ## Build and check the lowest direct dependency versions for advisories
	./scripts/min_versions.sh

coverage: ## Tests under instrumentation; fails under the floors
	mkdir -p $(COVERAGE_DIR)
	cargo llvm-cov --locked --json --summary-only --output-path $(COVERAGE_DIR)/summary.json
	python3 scripts/coverage_gate.py $(COVERAGE_DIR)/summary.json --min lines=$(COVERAGE_LINES) --min functions=$(COVERAGE_FUNCTIONS) --min regions=$(COVERAGE_REGIONS) --markdown $(COVERAGE_DIR)/summary.md

clean-coverage: ## Delete the instrumented build, which is as large as the normal one
	cargo llvm-cov clean

gates: fmt-check clippy test doc doc-coverage doc-examples ## The commit gates (deny, msrv, coverage and fuzz replay are their own CI jobs)

fuzz-build: ## Build every fuzz target (nightly, cargo-fuzz)
	$(CARGO_CMD) +nightly fuzz build $(FUZZ_FLAGS)

fuzz-targets: ## List the fuzz targets as a JSON array (fuzz.yml reads it)
	@$(CARGO_CMD) +nightly fuzz list | python3 -c 'import json, sys; print(json.dumps(sys.stdin.read().split()))'

fuzz-replay: ## Run each committed corpus once
	for t in $$($(CARGO_CMD) +nightly fuzz list); do $(CARGO_CMD) +nightly fuzz run $(FUZZ_FLAGS) $$t fuzz/corpus/$$t -- -runs=0 || exit 1; done

fuzz: ## Fuzz one target: make fuzz TARGET=i2np FUZZ_SECONDS=60
	$(CARGO_CMD) +nightly fuzz run $(FUZZ_FLAGS) $(TARGET) fuzz/corpus/$(TARGET) -- -max_total_time=$(FUZZ_SECONDS)

fuzz-cmin: ## Minimise one corpus before committing it: make fuzz-cmin TARGET=i2np
	$(CARGO_CMD) +nightly fuzz cmin $(FUZZ_FLAGS) $(TARGET) fuzz/corpus/$(TARGET)

fuzz-clean: ## Delete the fuzz build output
	$(CARGO_CMD) clean --manifest-path fuzz/Cargo.toml

release: ## Plan the release of VERSION on every channel; GO=1 does the steps that are left
	@test -n "$(VERSION)" || (echo "usage: make release VERSION=0.1.7 [GO=1]"; exit 2)
	python3 scripts/release.py --version $(VERSION) $(if $(GO),--go) $(if $(CARD),--card)

package-check: ## Build the crate from its tarball; publishes nothing
	$(CARGO_CMD) package --locked --allow-dirty

live: ## By hand only: join the real network and fetch an eepsite page (examples/live.rs)
	$(CARGO_CMD) run --release --example live -- $(LIVE_DIR) $(HOSTS)
