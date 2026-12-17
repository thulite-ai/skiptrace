# rust-paths example

A self-contained, zero-dependency Rust crate demonstrating realistic CI path-filter misses,
repo-wide blind spots, and `ENOENT` ghost probes across four jobs (`check`, `test`, `docs`,
`bench`).

## Repo-wide blind spots (any platform)

```sh
skiptrace blind-spots \
  --repo examples/rust-paths \
  --manifest examples/rust-paths/manifest.txt \
  --rules examples/rust-paths/filters.yml \
  --html blind-spots.html
```

`Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`, and `assets/` show up as blind spots
(with build-critical files ranked above `README.md` and `.gitignore`), and `bench` is flagged
as `COVERS NOTHING`.

## Live `cargo check` audit (Linux with `strace`)

```sh
skiptrace run \
  --repo examples/rust-paths \
  --manifest examples/rust-paths/manifest.txt \
  --job check \
  --rules examples/rust-paths/filters.yml \
  --explain --suggest --ghosts \
  --html audit.html \
  -- cargo check --offline --locked --target-dir /tmp/rust-paths-target
```

`cargo check` reads `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/util.rs`, and
`assets/banner.txt` (via `include_str!`), while probing missing `build.rs` and
`.cargo/config.toml`. Because `check` watches only `src/**`, `skiptrace` flags
`Cargo.toml`, `Cargo.lock`, and `assets/banner.txt` as `MISS`es, flags `build.rs`
and `.cargo/config.toml` as `GHOST MISS`es, computes replay-verified rules, and renders
the Vein HTML tracked-file × job matrix.
