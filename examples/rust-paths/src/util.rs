//! Small utility module so `rustc` opens multiple tracked files under `src/`.

pub fn normalize_label(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_whitespace() {
        assert_eq!(normalize_label("  build   check "), "build-check");
    }
}
