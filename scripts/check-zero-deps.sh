#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tree=$(cargo tree --offline --locked --workspace --target all --all-features -e all --prefix none --format '{p}')
version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml)
test -n "$version"
test "$tree" = "skiptrace v$version ($(pwd -P))"
test "$(sed -n 's/^name = "\(.*\)"/\1/p' Cargo.lock)" = skiptrace
if grep -q '^source = ' Cargo.lock; then exit 1; fi
echo "skiptrace: zero external crates"
