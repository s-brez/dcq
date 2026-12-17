use dcq::{DcqError, PartitionWriterLock};
use tempfile::tempdir;

#[test]
fn partition_writer_lock_exclusive_enforced_expected() {
    let temp = tempdir().expect("tempdir");
    let partition_dir = temp.path().join("partition");

    let lock = PartitionWriterLock::acquire(&partition_dir).expect("first lock");
    assert!(lock.path().ends_with(".writer.lock"));

    let err = PartitionWriterLock::acquire(&partition_dir).expect_err("second lock must fail");
    assert!(matches!(err, DcqError::HardStop(_)));

    drop(lock);
    PartitionWriterLock::acquire(&partition_dir).expect("lock can be re-acquired after drop");
}
