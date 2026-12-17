#![forbid(unsafe_code)]

pub mod util;

/// Embedded at compile time so `cargo check` reads `assets/banner.txt` even though
/// the naive `src/**` path filter ignores `assets/`.
pub const BANNER: &str = include_str!("../assets/banner.txt");

pub fn greeting(name: &str) -> String {
    format!("{} — {}", BANNER.trim(), util::normalize_label(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_includes_embedded_banner() {
        let msg = greeting("  ci-check  ");
        assert!(msg.contains("rust-paths-demo"));
        assert!(msg.ends_with("ci-check"));
    }
}
