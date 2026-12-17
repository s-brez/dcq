//! Small byte ranges exercise address and ownership boundaries without an OS mapping.
use crate::{
    crc32c_append, crc32c_of, DcqError, RecordKind, RuntimeRawCaptureSink, RuntimeRawPayloadWriter,
    RuntimeRawPayloadWriterError, SealRuntimePolicy,
};

fn writer(bytes: &mut [u8]) -> RuntimeRawPayloadWriter<'_> {
    RuntimeRawPayloadWriter::new(0, crc32c_append, SealRuntimePolicy::cold_path(), bytes)
}

#[test]
fn unaligned_records_borrow_only_their_payload_expected() {
    #[repr(align(8))]
    struct Aligned([u8; 48]);
    for offset in 0..8 {
        let mut backing = Aligned([0x55; 48]);
        let region = &mut backing.0[offset..offset + 24];
        region[..16].copy_from_slice(&crate::build_record_bytes(b"frame").unwrap());
        region[16..].copy_from_slice(&crate::build_record_bytes(b"").unwrap());
        let parsed = crate::parse_dcs_record_region(region, RecordKind::RawCapture, 0).unwrap();
        assert_eq!(parsed.payloads, [b"frame".as_slice(), b""]);
        assert_eq!(parsed.payloads[0].as_ptr(), region[8..].as_ptr());
        for cut in [1, 7, 8, 12, 15, 17, 23] {
            assert!(
                crate::parse_dcs_record_region(&region[..cut], RecordKind::RawCapture, 0).is_err()
            );
        }
    }
}

#[test]
#[allow(unsafe_code)]
fn fragmented_copy_matches_crc_and_preserves_guards_expected() {
    let input = [0x31, 0x38, 0x5a, 0x17, 0x41, 0x38, 0x22, 0xd3, 0x16];
    for cut in 0..=input.len() {
        let mut guarded = [0xff; 11];
        let mut w = writer(&mut guarded[1..10]);
        // SAFETY: input is a separate immutable array. Each observed slice
        // names exactly the bytes just copied into the disjoint destination.
        unsafe {
            w.copy_from_immutable_slice(&input[..cut]).unwrap();
            w.fill_next_with_observed_source(input.len() - cut, |dst, mut observer| {
                let src = &input[cut..];
                dst.copy_from_slice(src);
                for chunk in src.chunks(2) {
                    observer.observe(chunk);
                }
                Ok::<(), ()>(())
            })
            .unwrap();
        }
        assert_eq!(w.remaining(), 0);
        assert_eq!(w.finish().unwrap(), (crc32c_of(&input), false));
        assert_eq!(&guarded[1..10], &input);
        assert_eq!((guarded[0], guarded[10]), (0xff, 0xff));
    }
}

#[test]
fn failed_fill_discards_progress_and_partial_crc_expected() {
    let mut bytes = [0; 4];
    let mut w = writer(&mut bytes);
    w.copy_from_slice(b"A").unwrap();
    assert!(w.copy_from_slice(b"LONG").is_err());
    assert!(matches!(
        w.fill_next_with(usize::MAX, |_| Ok::<_, ()>(())),
        Err(RuntimeRawPayloadWriterError::Stage(DcqError::HardStop(_)))
    ));
    let failed = w.fill_next_with(3, |dst| {
        dst[0] = b'!';
        Err("cancel")
    });
    assert!(matches!(
        failed,
        Err(RuntimeRawPayloadWriterError::Fill("cancel"))
    ));
    assert_eq!(w.remaining(), 3);
    w.fill_next_with(3, |dst| {
        dst.copy_from_slice(b"BCD");
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(w.finish().unwrap().0, crc32c_of(b"ABCD"));
    assert_eq!(&bytes, b"ABCD");
    let mut partial = writer(&mut bytes);
    partial.copy_from_slice(b"A").unwrap();
    assert!(partial.finish().is_err());
}

#[test]
fn direct_buffer_cancellation_and_empty_acceptance_expected() {
    let mut sink = RuntimeRawCaptureSink::new(8).unwrap();
    sink.no_bp_staging_buffer_mut().unwrap()[..4].copy_from_slice(b"drop");
    assert!(sink.commit_no_bp_staged_len(9).is_err());
    assert!(sink.staged_payload().is_none());
    sink.commit_no_bp_staged_len(0).unwrap();
    assert_eq!(sink.staged_payload(), Some(b"".as_slice()));
    assert!(sink.no_bp_staging_buffer_mut().is_err());
    sink.clear_staged_payload();
    sink.stage_raw_payload(b"new").unwrap();
    assert_eq!(sink.staged_payload(), Some(b"new".as_slice()));
}
