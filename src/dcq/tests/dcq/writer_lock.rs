use dcq::{DcqError, PartitionWriterLock};
use tempfile::tempdir;

#[test]
fn single_writer_lock_enforcement() {
    let temp = tempdir().expect("tempdir");
    let partition_dir = temp
        .path()
        .join("candidate/node-a/raw/md.EXAMPLE.trade/mv2/nv2");

    let lock = PartitionWriterLock::acquire(&partition_dir).expect("first lock");
    let err = PartitionWriterLock::acquire(&partition_dir).expect_err("second lock fails");
    assert!(matches!(err, DcqError::HardStop(_)));

    drop(lock);
    PartitionWriterLock::acquire(&partition_dir).expect("lock released after drop");
}
