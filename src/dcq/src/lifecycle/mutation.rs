//! Cold file mutation exclusion for reclamation and segment reuse.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::constants::SEGMENT_HEADER_BYTES;
use crate::error::{DcqError, Result};
use crate::layout::SegmentHeader;

// The returned file owns the OS lock until close, including error unwinding.
// Locks follow the physical file, so aliases cannot split mutation ownership.
pub(crate) fn lock_segment_file(path: &Path) -> Result<File> {
    open_segment_file(path, true)?.ok_or(DcqError::FailClosed(
        "segment mutation lock was not acquired",
    ))
}

pub(crate) fn try_lock_segment_file(path: &Path) -> Result<Option<File>> {
    open_segment_file(path, false)
}

fn open_segment_file(path: &Path, wait: bool) -> Result<Option<File>> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    #[cfg(unix)]
    {
        let result = if wait {
            fs2::FileExt::lock_exclusive(&file)
        } else {
            fs2::FileExt::try_lock_exclusive(&file)
        };
        match result {
            Ok(()) => {}
            Err(error) if !wait && error.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(windows)]
    if !crate::windows_fs::lock_segment_mutation(&file, wait)? {
        return Ok(None);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, wait);
        return Err(DcqError::FailClosed(
            "segment mutation locking is unsupported",
        ));
    }
    #[cfg(any(unix, windows))]
    Ok(Some(file))
}

pub(crate) fn read_locked_segment_header(file: &mut File) -> Result<SegmentHeader> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = [0; SEGMENT_HEADER_BYTES];
    file.read_exact(&mut bytes)?;
    SegmentHeader::from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    #[test]
    fn segment_mutation_process_interruption_releases_file_expected() {
        const CHILD_PATH: &str = "DCQ_MUTATION_LOCK_TEST_CHILD_PATH";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let _file = lock_segment_file(Path::new(&path)).unwrap();
            println!("DCQ_MUTATION_LOCKED");
            std::io::stdout().flush().unwrap();
            let mut release = [0];
            std::io::stdin().read_exact(&mut release).unwrap();
            return;
        }

        // OS exclusion and process death need no market-data records.
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("segment");
        std::fs::write(&path, b"retained bytes").unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lifecycle::mutation::tests::segment_mutation_process_interruption_releases_file_expected",
                "--nocapture",
            ])
            .env(CHILD_PATH, &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "child exited before acquiring lock"
            );
            if line.contains("DCQ_MUTATION_LOCKED") {
                break;
            }
            line.clear();
        }
        let excluded = try_lock_segment_file(&path).unwrap().is_none();
        let readable = std::fs::read(&path).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            excluded,
            "second process entered the segment mutation interval"
        );
        assert_eq!(readable, b"retained bytes");
        assert!(try_lock_segment_file(&path).unwrap().is_some());
        assert_eq!(std::fs::read(&path).unwrap(), b"retained bytes");
    }
}
