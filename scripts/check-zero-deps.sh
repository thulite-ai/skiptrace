#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tree=$(cargo tree --offline --locked --workspace --target all --all-features -e all --prefix none --format '{p}')
test "$tree" = "filter-audit v0.1.0 ($(pwd -P))"
test "$(sed -n 's/^name = "\(.*\)"/\1/p' Cargo.lock)" = filter-audit
if grep -q '^source = ' Cargo.lock; then exit 1; fi
echo "filter-audit: zero external crates"
