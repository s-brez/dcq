use super::*;

#[test]
fn writer_liveness_timeout_enforced_expected() {
    let mut monitor = WriterLivenessMonitor::new(Some(Duration::from_millis(20)));
    monitor.mark_progress();
    thread::sleep(Duration::from_millis(30));
    let err = monitor.check().expect_err("must time out");
    assert!(err.to_string().contains("hard-stop"));
}
