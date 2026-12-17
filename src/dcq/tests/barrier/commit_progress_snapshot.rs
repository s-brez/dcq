use super::*;

#[test]
fn commit_progress_snapshot_coherent_under_contention_expected() {
    const SCALE: u64 = 13;
    let progress = Arc::new(CommitProgress::new(0, 0));
    let writer_done = Arc::new(AtomicBool::new(false));

    let writer_progress = Arc::clone(&progress);
    let writer_done_flag = Arc::clone(&writer_done);
    let writer = std::thread::spawn(move || {
        for group in 1..=200_000u64 {
            writer_progress.publish_release(group, group * SCALE);
        }
        writer_done_flag.store(true, Ordering::Release);
    });

    let mut readers = Vec::new();
    for _ in 0..4 {
        let reader_progress = Arc::clone(&progress);
        let reader_done_flag = Arc::clone(&writer_done);
        readers.push(std::thread::spawn(move || {
            while !reader_done_flag.load(Ordering::Acquire) {
                let (group, end) = reader_progress.snapshot_acquire();
                assert_eq!(end, group * SCALE, "snapshot pair must remain coherent");
            }
            for _ in 0..1024 {
                let (group, end) = reader_progress.snapshot_acquire();
                assert_eq!(
                    end,
                    group * SCALE,
                    "final snapshot pair must remain coherent"
                );
            }
        }));
    }

    writer.join().expect("writer join");
    for reader in readers {
        reader.join().expect("reader join");
    }
}
