//! Immutable DCS v1 examples. Only temporary copies reach file-backed APIs.
//! Small record counts isolate exact offsets, sequence boundaries and recovery effects.
use std::{
    fs,
    path::{Path, PathBuf},
};

use dcq::*;
use sha2::{Digest, Sha256};

#[path = "compatibility/corruption.rs"]
mod corruption;
#[path = "compatibility/encoding.rs"]
mod encoding;
#[path = "compatibility/recovery.rs"]
mod recovery;

const CAPACITY: usize = 2 << 20;
const FIRST_END: u64 = 12_424;
const SECOND_END: u64 = 12_560;
// Hash the original full file, including the omitted zero suffix.
const CORPUS: &[(&str, usize, &str)] = &[
    (
        "hint.bin",
        4096,
        "068745c505b1bb954ac501fb6a8cfbf73c24e4d1a6170ebcca38bd061fa45426",
    ),
    (
        "incident.bin",
        788,
        "c00a22bdf39dd5cbabcfc6ac5bc31a8a873afb3babe6082fe57b987b1d0d0fa4",
    ),
    (
        "index.bin",
        96,
        "891c997364d25c6e040983956b338015fba233e170eb9c9a0704d32562c9f7e4",
    ),
    (
        "manifest.bin",
        108,
        "caf5023df2f82db0cb9ec5933dd351ac99fb67fab1219025a4684acb89deeb3c",
    ),
    (
        "cursor.bin",
        464,
        "3c161166b221102ce3e7c3e2ae929f66ebdc1a8f94e6ac12733cda3141a87ef0",
    ),
    (
        "checkpoint.bin",
        320,
        "c2962a02ff4306940a10ba12ee4bd5d6c412c1dfc69d846c40010c6abd3ea8fe",
    ),
    (
        "raw.prefix",
        12560,
        "64363d2b9b32da9df400e9339283962ad25d8158e961c6608a7a99767c6509b4",
    ),
    (
        "prepared.prefix",
        12288,
        "25fceec8722efb020b0bd1a88c329e251db432bb8af28954eb9b358d8392967b",
    ),
    (
        "sealed.prefix",
        12624,
        "f2c94f396fbc76ecab426af9af1177fcda4f18fa709ec4792f9cd37e787db83e",
    ),
    (
        "mixed.prefix",
        13576,
        "f2c50cab2000e9c9bfd4bf015a1a4956bb65083750e354c01579357d5f2b86da",
    ),
    (
        "partial.prefix",
        12720,
        "7575d983b6b3bda60eae1948d0e1879c6e40db2accd789724764c31b45374cfb",
    ),
    (
        "candidate.prefix",
        13240,
        "6aacd52f8dc3846c7f4e19e09f0cf95288c5b0359ea3faa1861d8ad5914f5065",
    ),
    (
        "successor.prefix",
        12456,
        "e8cb69517e5f2756004a182ea528ff653e43266efa274824dc126f26b0ad85ae",
    ),
    (
        "quarantine.prefix",
        12456,
        "a65ef6b50ed07325cadf1781622f5c5543a8f94039362595e6cb6ce4c3aadfe4",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data/dcs-v1")
}

fn fixture(name: &str) -> Vec<u8> {
    let (_, len, hash) = CORPUS
        .iter()
        .find(|(file, ..)| *file == name)
        .expect("registered fixture");
    let mut bytes = fs::read(root().join(name)).unwrap();
    assert_eq!(bytes.len(), *len, "stored size of {name}");
    if name.ends_with(".prefix") {
        bytes.resize(CAPACITY, 0);
    }
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        *hash,
        "fixture {name}"
    );
    bytes
}

#[test]
fn exact_fixture_inventory_expected() {
    let mut files = fs::read_dir(root())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            entry.file_name().into_string().unwrap()
        })
        .collect::<Vec<_>>();
    files.sort();
    let mut names = CORPUS.iter().map(|(name, ..)| *name).collect::<Vec<_>>();
    names.sort();
    assert_eq!(files, names);
    for name in names {
        fixture(name);
    }
}

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .unwrap()
}

fn partition(dir: &Path, kind: DcqKind) -> PathBuf {
    let id = identity();
    dir.join(id.node_id)
        .join(kind.as_str())
        .join(id.subject)
        .join(id.payload_lineage_id)
        .join(id.normalization_profile_id)
}

fn install(dir: &Path, kind: DcqKind, file_id: u64, bytes: &[u8]) -> PathBuf {
    let partition = partition(dir, kind);
    fs::create_dir_all(&partition).unwrap();
    let path = partition.join(format_segment_file_name(file_id).unwrap());
    fs::write(&path, bytes).unwrap();
    path
}

fn assert_bytes(actual: &[u8], expected: &[u8]) {
    if actual == expected {
        return;
    }
    assert_eq!(actual.len(), expected.len());
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!(
            "byte {i} differs, got {:#04x}, expected {:#04x}",
            actual[i], expected[i]
        );
    }
}

const BACKENDS: [RecoveryScanIoBackend; 3] = [
    RecoveryScanIoBackend::MmapPrefault,
    RecoveryScanIoBackend::Pread,
    RecoveryScanIoBackend::PreadDontcache,
];

fn scan(backend: RecoveryScanIoBackend) -> RecoveryScanConfig {
    RecoveryScanConfig {
        scan_io_backend: backend,
        ..Default::default()
    }
}
