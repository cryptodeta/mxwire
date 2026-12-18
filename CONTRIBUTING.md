# Contributing to mxwire

Thank you for your interest in contributing to **mxwire**!

## Development Prerequisites

- Rust toolchain `>= 1.80` (with `rustfmt` and `clippy` components).

## Local Checks

Before opening a pull request, please ensure all workspace checks pass cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

## Coding Standards

- `#![forbid(unsafe_code)]` is enforced workspace-wide.
- Follow strict Clippy pedantic lints configured in the root `Cargo.toml`.
- Keep protocol, policy, and queue logic decoupled from concrete network/database implementations via async traits so every layer remains unit-testable without external services.
- Include unit tests for any new RFC parsing, policy evaluation, or state machine behavior.
