use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, pin_commit_marker_pages,
    prepare_new_segment, DcqIdentity, DcqKind,
};

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

#[test]
fn virtual_lock_enforced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        41,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    #[cfg(windows)]
    {
        let _pin = pin_commit_marker_pages(true, &prepared.path)
            .expect("windows certified commit marker pinning should use VirtualLock");
    }

    #[cfg(not(windows))]
    {
        let _uncertified =
            pin_commit_marker_pages(false, &prepared.path).expect("non-certified no-op path");
    }
}
