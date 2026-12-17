.PHONY: all build test bench deploy-testnet judge-demo judge-offline clean

all: build test

build:
	stellar contract build

test:
	cargo test --workspace -- --nocapture

bench:
	cargo test -p aegis-vault bench_mldsa_footprint -- --nocapture

deploy-testnet:
	./scripts/deploy-testnet.sh

judge-demo:
	./scripts/judge-demo.sh --testnet

judge-offline:
	./scripts/judge-demo.sh --offline

clean:
	cargo clean
