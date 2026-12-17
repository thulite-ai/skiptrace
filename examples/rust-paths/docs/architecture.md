# Architecture

`rust-paths-demo` embeds `assets/banner.txt` at compile time via `include_str!`
and splits its logic across `src/lib.rs` and `src/util.rs`.
