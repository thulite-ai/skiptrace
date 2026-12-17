use rust_paths_demo::greeting;

#[test]
fn public_greeting_formats_cleanly() {
    assert!(greeting("release").contains("release"));
}
