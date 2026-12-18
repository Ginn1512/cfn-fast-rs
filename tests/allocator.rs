// src/main.rs sets mimalloc's arena_eager_commit by its number (4), read from the headers of libmimalloc-sys 0.1.49:
// libmimalloc-sys names no constant for it. A newer libmimalloc-sys may number its options differently, and then that
// line would quietly change another option of the static Linux release. So an update of it stops here first.

#[test]
fn mimalloc_option_number_was_checked_for_this_libmimalloc_sys() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
    let version = lock
        .split("[[package]]")
        .find(|p| p.contains("name = \"libmimalloc-sys\""))
        .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = ")))
        .map(|v| v.trim_matches('"'));
    assert_eq!(
        version,
        Some("0.1.49"),
        "libmimalloc-sys changed: check that mi_option_arena_eager_commit is still 4 in its c_src/mimalloc/v2 and v3 \
         include/mimalloc.h, then update this test and the comment in src/main.rs"
    );
}
