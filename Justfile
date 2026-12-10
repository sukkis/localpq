test:
    cargo test

fmt:
    cargo fmt --check

clippy:
    cargo clippy -- -D warnings

all: fmt clippy test