test:
    cargo test

fmt:
    cargo fmt --check

clippy:
    cargo clippy --locked --all-targets -- -D warnings

all: fmt clippy test