# Contributing

Describe the command, input, expected verdict and actual verdict. For a
trace parser change, include the smallest synthetic event stream that shows
the difference. For a selector change, include a matching and a missing path.
Keep private repository paths, command arguments and raw production logs out
of issues and fixtures.

Use the pinned Rust toolchain. Linux tests require Git, Python 3, a POSIX shell,
cat, strace and permission to trace a child process.

    sh scripts/check-zero-deps.sh
    cargo test --locked --offline --workspace
    cargo clippy --locked --offline --workspace --all-targets -- -D warnings
    cargo fmt --all -- --check

Keep the library and binary free of unsafe Rust and external crates. Changes
are released under the MIT or Apache-2.0 license at the recipient's option.
