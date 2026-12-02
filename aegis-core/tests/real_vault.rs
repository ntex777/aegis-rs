//! Interoperability check against vaults produced by the real Aegis app.
//! The fixtures are not bundled (they belong to the Aegis project, GPLv3);
//! download them as described in the README. Tests skip if they are absent.

use std::path::Path;

fn fixture(name: &str) -> Option<String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read_to_string(p).ok()
}

#[test]
fn encrypted_vault_from_aegis_matches_its_plain_export() {
    let (Some(enc), Some(plain)) = (fixture("aegis_encrypted.json"), fixture("aegis_plain.json")) else {
        eprintln!("fixtures missing, skipping");
        return;
    };
    let a = aegis_core::open(&enc, "test").expect("decrypt with password 'test'");
    let b = aegis_core::open(&plain, "").expect("read plain vault");
    assert!(!a.entries.is_empty());
    assert_eq!(a.entries.len(), b.entries.len());
    for (x, y) in a.entries.iter().zip(&b.entries) {
        assert_eq!(x.uuid, y.uuid);
        assert_eq!(x.title(), y.title());
        // Same secret and parameters => same code at any instant.
        for t in [0u64, 59, 1_700_000_000] {
            match (x.code(t), y.code(t)) {
                (Ok(c1), Ok(c2)) => assert_eq!(c1.text, c2.text, "{} @ {t}", x.title()),
                (Err(_), Err(_)) => {}
                _ => panic!("mismatch for {}", x.title()),
            }
        }
    }
    assert!(aegis_core::open(&enc, "nope").is_err());
}
