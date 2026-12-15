test:
    cargo test

# Opt-in test against the real ssh on PATH (also run in CI).
smoke:
    cargo test --test real_ssh_smoke_test -- --ignored

# Slow tests that wait for the child process timeout (about 2 s).
timeout:
    cargo test --lib timeout -- --ignored

fmt:
    cargo fmt --check

clippy:
    cargo clippy --locked --all-targets -- -D warnings

all: fmt clippy test
