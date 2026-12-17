use std::fs::File;

pub fn observe(hint: &File, data: &File) -> dcq::Result<dcq::PublisherHintFdProvenance> {
    #[cfg(unix)]
    {
        dcq::observe_publisher_hint_fd_provenance(hint, data)
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::FileExt, io::AsRawHandle};

        // The Unix probe must fail closed. Check the handles on a disposable file
        // before exercising the Windows attestation contract.
        assert!(matches!(
            dcq::observe_publisher_hint_fd_provenance(hint, data),
            Err(dcq::DcqError::FailClosed(
                "publisher hint fd provenance observation is unsupported on this platform"
            ))
        ));
        let dedicated = hint.as_raw_handle() != data.as_raw_handle();
        let read_only = match hint.seek_write(b"d", 0) {
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
            Ok(1) => false,
            result => panic!("unexpected write probe result {result:?}"),
        };
        Ok(dcq::PublisherHintFdProvenance::runtime_attested_equivalent(
            dedicated && read_only,
        ))
    }
}
