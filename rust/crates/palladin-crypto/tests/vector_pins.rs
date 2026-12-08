//! Every pinned fixture directory under `vectors/` still matches its SHA256SUMS manifest, so a
//! fixture can only change together with its recorded digest.

use std::path::Path;

use sha2::{Digest, Sha256};

fn verify(directory: &str) -> usize {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors")
        .join(directory);
    let manifest = std::fs::read_to_string(root.join("SHA256SUMS")).expect("SHA256SUMS");
    let mut count = 0;
    for line in manifest.lines() {
        let (digest, path) = line.split_once("  ").expect("shasum line");
        let bytes = std::fs::read(root.join(path.trim_start_matches("./"))).expect(path);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            digest,
            "{directory}/{path}"
        );
        count += 1;
    }
    count
}

#[test]
fn pinned_fixtures_match_their_manifests() {
    assert!(verify("protocol") >= 70);
    assert!(verify("agent") >= 2);
    assert!(verify("root-vault-v2") >= 8);
}
