# To try AegisPQ without keys, use `npm run demo`.
.PHONY: all build test lint bench deploy-testnet judge-demo judge-fast judge-offline clean

all: build test

build:
	stellar contract build

test:
	cargo test --workspace -- --nocapture

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

bench:
	cargo test -p aegis-harness bench_mldsa_footprint -- --nocapture

deploy-testnet:
	./scripts/deploy-testnet.sh

judge-demo:
	./scripts/judge-demo.sh --testnet

judge-fast:
	./scripts/judge-demo.sh --testnet --fast

judge-offline:
	./scripts/judge-demo.sh --offline

clean:
	cargo clean
