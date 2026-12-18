//! Crash evidence for a Linux market raw writer. An open generation cannot
//! become eligible through loss of both incident files or through Drop.
use super::PartitionWriterLock;
use crate::identity::DcqKind;
use crate::{DcqError, Result};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

pub(crate) const NAME: &str = "raw-activation.v1";
// An empty, single-link entry is an additional restriction only. Its
// absence never overrides an open generation or either incident ledger.
pub(crate) const CLOSING: &str = "raw-activation.v1.closing";
const SIZE: usize = 176;

#[cfg(test)]
thread_local! {
    static REPLACE_CLOSING: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
    static FAIL_CLOSE_AFTER_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_FIRST_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_FIRST_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_PRESTART_AFTER_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
const INVALID: DcqError = DcqError::HardStop("invalid market raw activation record");
const CHANGED: DcqError = DcqError::HardStop("market raw activation identity changed");
type Digest32 = [u8; 32];

/// One fixed-size record. The lock must remain held across each transition.
/// No open metadata descriptor survives a transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawWriterActivation {
    partition: Digest32,
    enrollment: Digest32,
    generation: u64,
    open: bool,
    prior_stops: Digest32,
    permit: Digest32,
    file: (u64, u64),
    closing: Option<(u64, u64)>,
}

/// Derive the activation enrollment owned by one immutable release generation.
pub fn raw_writer_generation_enrollment(candidate_generation_sha256: &str) -> Result<Digest32> {
    if candidate_generation_sha256.len() != 64
        || candidate_generation_sha256
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        return Err(DcqError::HardStop(
            "market raw activation generation digest is invalid",
        ));
    }
    Ok(Sha256::new()
        .chain_update(b"dcq-market-raw-release-generation/v1\0")
        .chain_update(candidate_generation_sha256.as_bytes())
        .finalize()
        .into())
}

fn identity(dir: &Path) -> Result<Digest32> {
    let key = crate::segment::partition_key_from_partition_dir(dir)?;
    if key.dcq_kind != DcqKind::Raw || !key.identity.subject.starts_with("md.") {
        return Err(INVALID);
    }
    Ok(Sha256::new()
        .chain_update(b"dcq-market-raw/v1\0")
        .chain_update(key.identity.node_id.as_bytes())
        .chain_update(key.identity.partition_hash())
        .finalize()
        .into())
}

fn checked_file(dir: &Path, file: &File, length: u64) -> Result<(u64, u64)> {
    let actual = file.metadata()?;
    let named = fs::symlink_metadata(dir.join(NAME))?;
    let parent = fs::symlink_metadata(dir)?;
    if !parent.is_dir()
        || !named.is_file()
        || !actual.is_file()
        || actual.len() != length
        || actual.nlink() != 1
        || parent.dev() != actual.dev()
        || (actual.dev(), actual.ino()) != (named.dev(), named.ino())
    {
        return Err(CHANGED);
    }
    Ok((actual.dev(), actual.ino()))
}

fn closing_entry(dir: &Path) -> Result<Option<(u64, u64)>> {
    let named = match fs::symlink_metadata(dir.join(CLOSING)) {
        Ok(named) => named,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parent = fs::symlink_metadata(dir)?;
    if !parent.is_dir()
        || !named.is_file()
        || named.nlink() != 1
        || named.len() != 0
        || named.dev() != parent.dev()
    {
        return Err(CHANGED);
    }
    Ok(Some((named.dev(), named.ino())))
}

fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    o
}

impl RawWriterActivation {
    fn prospective(lock: &PartitionWriterLock, enrollment: Digest32) -> Result<(Self, &Path)> {
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        if enrollment == [0; 32] || closing_entry(dir)?.is_some() || Self::present(dir)? {
            return Err(INVALID);
        }
        Ok((Self::initial(dir, enrollment)?, dir))
    }

    fn initial(dir: &Path, enrollment: Digest32) -> Result<Self> {
        Ok(Self {
            partition: identity(dir)?,
            enrollment,
            open: false,
            generation: 0,
            prior_stops: [0; 32],
            permit: [0; 32],
            file: (0, 0),
            closing: None,
        })
    }

    /// Project the signed input for dormant preparation. This pure calculation
    /// grants no admission. Selection must reread both ledgers and recompute
    /// under the actual partition lock before enrollment.
    pub fn planned_generation_permit(
        dir: &Path,
        generation: &str,
        stops: Digest32,
    ) -> Result<Digest32> {
        Self::initial(dir, raw_writer_generation_enrollment(generation)?)?.required_permit(stops)
    }

    /// Project a restart from a specific previously armed record. An open
    /// writer can only advance through a fresh grant derived from that record.
    pub fn retained_generation_permit(
        lock: &PartitionWriterLock,
        generation: &str,
        record_digest: Digest32,
        stops: Digest32,
    ) -> Result<Digest32> {
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        let record = Self::inspect(dir)?;
        let permit = record.verify_retained_generation_permit(generation, record_digest, stops)?;
        lock.verify_partition(dir)?;
        Ok(permit)
    }

    /// Replay a held start before the edge arms the next generation. The
    /// original record and the stop history must still yield the signed grant.
    pub fn verify_retained_generation_permit(
        &self,
        generation: &str,
        record_digest: Digest32,
        stops: Digest32,
    ) -> Result<Digest32> {
        if self.generation == 0 || Digest32::from(Sha256::digest(self.encode())) != record_digest {
            return Err(CHANGED);
        }
        self.generation_permit(generation, stops)
    }

    /// Match the durable enrollment on a replayed start without arming or
    /// replacing an already active writer. Runtime liveness is checked separately.
    pub fn verify_generation_receipt(
        &self,
        generation: &str,
        stops: Digest32,
        permit: Digest32,
    ) -> Result<()> {
        if self.enrollment != raw_writer_generation_enrollment(generation)?
            || self.closing.is_some()
            || permit == [0; 32]
            || self.permit != permit
            || (self.generation == 0 && self.durable_permit(stops)? != permit)
            || (self.generation != 0 && self.prior_stops != stops)
        {
            return Err(CHANGED);
        }
        Ok(())
    }

    /// Prove the first writer is still open on the inspected record.
    /// A clean restart can reuse the permit while advancing the opening count.
    pub fn verify_first_open_receipt(
        &self,
        generation: &str,
        permit: Digest32,
        record_digest: Digest32,
    ) -> Result<()> {
        if self.generation != 1
            || !self.open
            || Digest32::from(Sha256::digest(self.encode())) != record_digest
        {
            return Err(CHANGED);
        }
        self.verify_generation_receipt(generation, [0; 32], permit)
    }

    /// Verify the second opening after an unsettled first opening with no raw stop.
    /// Rebuild the original permit and record before checking the replacement grant.
    pub fn verify_second_open_receipt(
        &self,
        enrollment_generation: &str,
        first_digest: Digest32,
        permit: Digest32,
        record_digest: Digest32,
    ) -> Result<()> {
        if self.generation != 2
            || !self.open
            || Digest32::from(Sha256::digest(self.encode())) != record_digest
        {
            return Err(CHANGED);
        }
        self.verify_generation_receipt(enrollment_generation, [0; 32], permit)?;
        let mut prior = self.clone();
        prior.generation = 0;
        prior.open = false;
        prior.permit = [0; 32];
        prior.permit = prior.required_permit([0; 32])?;
        prior.generation = 1;
        prior.open = true;
        prior.verify_first_open_receipt(enrollment_generation, prior.permit, first_digest)?;
        if prior.required_permit([0; 32])? != permit {
            return Err(CHANGED);
        }
        Ok(())
    }

    /// Compute the first permit without creating activation state. The caller
    /// can publish this exact digest while the partition remains held closed.
    pub fn prospective_initial_permit(
        lock: &PartitionWriterLock,
        enrollment: Digest32,
        stops: Digest32,
    ) -> Result<Digest32> {
        let (record, dir) = Self::prospective(lock, enrollment)?;
        let permit = record.required_permit(stops)?;
        lock.verify_partition(dir)?;
        Ok(permit)
    }

    /// Enroll only when the already signed first permit matches the exact
    /// partition identity, enrollment and retained stop prefixes. A mismatch
    /// is rejected before any activation file is created.
    pub fn enroll_for_permit(
        lock: &PartitionWriterLock,
        enrollment: Digest32,
        stops: Digest32,
        signed_permit: Digest32,
    ) -> Result<Self> {
        if signed_permit == [0; 32]
            || Self::prospective_initial_permit(lock, enrollment, stops)? != signed_permit
        {
            return Err(DcqError::HardStop(
                "market raw activation enrollment requires its signed first permit",
            ));
        }
        let record = Self::enroll_record(lock, enrollment, signed_permit)?;
        if record.required_permit(stops)? != signed_permit || record.permit != signed_permit {
            return Err(CHANGED);
        }
        Ok(record)
    }

    /// Create the generation-bound activation once, verify an interrupted
    /// pre-start retry, or replace an unused pre-start enrollment with the
    /// exact permit signed for a successor release generation.
    pub fn enroll_or_verify_for_generation(
        lock: &Arc<PartitionWriterLock>,
        candidate_generation_sha256: &str,
        stops: Digest32,
        signed_permit: Digest32,
    ) -> Result<Self> {
        let enrollment = raw_writer_generation_enrollment(candidate_generation_sha256)?;
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        if !Self::present(dir)? {
            return Self::enroll_for_permit(lock, enrollment, stops, signed_permit);
        }
        let mut record = Self::inspect(dir)?;
        if record.generation != 0 || record.open {
            return Err(CHANGED);
        }
        let mut unsigned = record.clone();
        unsigned.enrollment = enrollment;
        unsigned.permit = [0; 32];
        if signed_permit == [0; 32] || unsigned.required_permit(stops)? != signed_permit {
            return Err(CHANGED);
        }
        if record.closing.is_some() {
            record = record.settle_interrupted_prestart(lock, enrollment, signed_permit)?;
        } else if record.enrollment != enrollment || record.permit != signed_permit {
            record = record.transition(lock, None, |next| {
                next.enrollment = enrollment;
                next.permit = signed_permit;
                Ok(())
            })?;
        } else {
            // A failed directory sync can leave a matching name visible.
            let file = options().write(true).open(dir.join(NAME))?;
            let parent = options().open(dir)?;
            record.confirm_publication(lock, dir, &file, &parent)?;
        }
        if record.enrollment != enrollment || record.required_permit(stops)? != signed_permit {
            return Err(CHANGED);
        }
        lock.verify_partition(dir)?;
        Ok(record)
    }

    /// Compute the exact release-generation permit without mutation. This
    /// also supports a bounded SelectCandidate retry after an earlier Start
    /// enrolled only a prefix of the host's partitions.
    pub fn prospective_generation_permit(
        lock: &PartitionWriterLock,
        candidate_generation_sha256: &str,
        stops: Digest32,
    ) -> Result<Digest32> {
        let enrollment = raw_writer_generation_enrollment(candidate_generation_sha256)?;
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        if !Self::present(dir)? {
            return Self::prospective_initial_permit(lock, enrollment, stops);
        }
        let mut record = Self::inspect(dir)?;
        if record.generation != 0 || record.open {
            return Err(CHANGED);
        }
        record.enrollment = enrollment;
        record.permit = [0; 32];
        let permit = record.required_permit(stops)?;
        lock.verify_partition(dir)?;
        Ok(permit)
    }

    /// Verify that the durable activation grant belongs to the running release
    /// generation and return its exact permit for the retained stop prefixes.
    pub fn generation_permit(
        &self,
        candidate_generation_sha256: &str,
        stops: Digest32,
    ) -> Result<Digest32> {
        if self.enrollment != raw_writer_generation_enrollment(candidate_generation_sha256)?
            || self.permit == [0; 32]
        {
            return Err(CHANGED);
        }
        self.required_permit(stops)
    }

    /// Return the deployment-issued permit only when it was durably embedded
    /// in this record and still matches the retained stop prefixes.
    pub fn durable_permit(&self, stops: Digest32) -> Result<Digest32> {
        if self.closing.is_some() {
            return Err(CHANGED);
        }
        let required = self.required_permit(stops)?;
        if self.permit == [0; 32] || self.permit != required {
            return Err(CHANGED);
        }
        Ok(required)
    }

    fn encode(&self) -> [u8; SIZE] {
        let mut b = [0; SIZE];
        b[..7].copy_from_slice(b"OMRAW01");
        b[7] = u8::from(self.open);
        b[8..16].copy_from_slice(&self.generation.to_le_bytes());
        b[16..48].copy_from_slice(&self.partition);
        b[48..80].copy_from_slice(&self.enrollment);
        b[80..112].copy_from_slice(&self.prior_stops);
        b[112..144].copy_from_slice(&self.permit);
        let digest = Sha256::digest(&b[..144]);
        b[144..].copy_from_slice(&digest);
        b
    }

    fn read_from(dir: &Path, file: &File) -> Result<Self> {
        let id = checked_file(dir, file, SIZE as u64)?;
        let mut b = [0; SIZE];
        file.read_exact_at(&mut b, 0)?;
        let record = Self {
            partition: identity(dir)?,
            enrollment: b[48..80].try_into().map_err(|_| INVALID)?,
            generation: u64::from_le_bytes(b[8..16].try_into().map_err(|_| INVALID)?),
            open: b[7] == 1,
            prior_stops: b[80..112].try_into().map_err(|_| INVALID)?,
            permit: b[112..144].try_into().map_err(|_| INVALID)?,
            file: id,
            closing: closing_entry(dir)?,
        };
        if b != record.encode()
            || record.enrollment == [0; 32]
            || (record.generation == 0 && (record.open || record.prior_stops != [0; 32]))
            || (record.generation != 0 && record.permit == [0; 32])
        {
            return Err(INVALID);
        }
        Ok(record)
    }

    /// Detect enrollment on a path that would otherwise use an older profile.
    pub fn present(dir: &Path) -> Result<bool> {
        match fs::symlink_metadata(dir.join(NAME)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(closing_entry(dir)?.is_some()),
            Err(e) => Err(e.into()),
        }
    }

    /// Inspect exact retained bytes. A missing record is always an error.
    pub fn inspect(dir: &Path) -> Result<Self> {
        Self::read_from(dir, &options().open(dir.join(NAME))?)
    }

    /// The guarded, non-serving preparation supplies its unique enrollment
    /// digest. Never called as a fallback when inspection fails.
    pub fn enroll(lock: &PartitionWriterLock, enrollment: Digest32) -> Result<Self> {
        Self::enroll_record(lock, enrollment, [0; 32])
    }

    fn enroll_record(
        lock: &PartitionWriterLock,
        enrollment: Digest32,
        initial_permit: Digest32,
    ) -> Result<Self> {
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        let partition = identity(dir)?;
        if enrollment == [0; 32] || closing_entry(dir)?.is_some() {
            return Err(INVALID);
        }
        let parent = options().open(dir)?;
        use std::os::fd::AsRawFd;
        // An unlinked inode disappears on process death. linkat publishes
        // complete bytes exclusively and never replaces an unknown record.
        let file = options()
            .write(true)
            .custom_flags(nix::libc::O_TMPFILE | nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(dir)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 0 || meta.dev() != parent.metadata()?.dev() {
            return Err(CHANGED);
        }
        let record = Self {
            partition,
            enrollment,
            open: false,
            generation: 0,
            prior_stops: [0; 32],
            permit: initial_permit,
            file: (meta.dev(), meta.ino()),
            closing: None,
        };
        file.write_all_at(&record.encode(), 0)?;
        #[cfg(test)]
        if FAIL_FIRST_WRITE.with(|fail| fail.replace(false)) {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EIO).into());
        }
        crate::sync_storage_metadata(&file, dir, true)?;
        lock.verify_partition(dir)?;
        if closing_entry(dir)?.is_some() {
            return Err(CHANGED);
        }
        let descriptor = format!("/proc/self/fd/{}", file.as_raw_fd());
        nix::unistd::linkat(
            None,
            descriptor.as_str(),
            Some(parent.as_raw_fd()),
            NAME,
            nix::fcntl::AtFlags::AT_SYMLINK_FOLLOW,
        )
        .map_err(std::io::Error::from)?;
        record.confirm_publication(lock, dir, &file, &parent)?;
        Ok(record)
    }

    fn confirm_publication(
        &self,
        lock: &PartitionWriterLock,
        dir: &Path,
        file: &File,
        parent: &File,
    ) -> Result<()> {
        lock.verify_partition(dir)?;
        let held = parent.metadata()?;
        let named = fs::symlink_metadata(dir)?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || Self::read_from(dir, file)? != *self
        {
            return Err(CHANGED);
        }
        crate::sync_storage_metadata(file, &dir.join(NAME), true)?;
        #[cfg(test)]
        if FAIL_FIRST_DIRECTORY_SYNC.with(|fail| fail.replace(false)) {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EIO).into());
        }
        crate::sync_storage_metadata(parent, dir, true)?;
        if Self::read_from(dir, file)? != *self {
            return Err(CHANGED);
        }
        lock.verify_partition(dir)
    }

    fn persist(
        &self,
        lock: &PartitionWriterLock,
        dir: &Path,
        file: &File,
        expected_length: u64,
        retiring: Option<(&crate::LinuxPartitionBarrier, &Arc<PartitionWriterLock>)>,
    ) -> Result<()> {
        lock.verify_partition(dir)?;
        let write_record = || {
            if closing_entry(dir)? != self.closing
                || checked_file(dir, file, expected_length)? != self.file
            {
                return Err(CHANGED);
            }
            file.write_all_at(&self.encode(), 0)?;
            #[cfg(test)]
            if self.generation == 0
                && self.closing.is_some()
                && FAIL_PRESTART_AFTER_WRITE.with(|fail| fail.replace(false))
            {
                return Err(std::io::Error::from_raw_os_error(nix::libc::EIO).into());
            }
            #[cfg(test)]
            if !self.open
                && self.generation > 0
                && FAIL_CLOSE_AFTER_WRITE.with(|fail| fail.replace(false))
            {
                return Err(std::io::Error::from_raw_os_error(nix::libc::EIO).into());
            }
            Ok(())
        };
        if let Some((barrier, owner)) = retiring {
            barrier.retire_activation(owner, file, write_record)?;
        } else {
            write_record()?;
            crate::sync_storage_metadata(file, &dir.join(NAME), true)?;
        }
        if &Self::read_from(dir, file)? != self {
            return Err(CHANGED);
        }
        lock.verify_partition(dir)
    }

    /// Evidence signed for this node and surface. A clean restart can reuse
    /// only the prior decision and the same two incident prefixes.
    pub fn required_permit(&self, stops: Digest32) -> Result<Digest32> {
        if self.generation == 0 {
            let mut unsigned = self.clone();
            unsigned.permit = [0; 32];
            let expected: Digest32 = Sha256::new()
                .chain_update(b"dcq-raw-requalification/v1\0")
                .chain_update(unsigned.encode())
                .chain_update(stops)
                .finalize()
                .into();
            if self.permit != [0; 32] && self.permit != expected {
                return Err(CHANGED);
            }
            return Ok(expected);
        }
        if self.generation != 0 && !self.unsettled() {
            if stops != self.prior_stops {
                return Err(CHANGED);
            }
            return Ok(self.permit);
        }
        if self.prior_stops != [0; 32] && stops == [0; 32] {
            return Err(CHANGED);
        }
        let domain: &[u8] = if self.closing.is_some() {
            b"dcq-raw-interrupted-close/v1\0"
        } else {
            b"dcq-raw-requalification/v1\0"
        };
        Ok(Sha256::new()
            .chain_update(domain)
            .chain_update(self.encode())
            .chain_update(stops)
            .finalize()
            .into())
    }

    /// Whether the original writer never proved a clean drain.
    pub fn unsettled(&self) -> bool {
        self.open || self.closing.is_some()
    }

    fn transition(
        self,
        lock: &Arc<PartitionWriterLock>,
        retiring: Option<&crate::LinuxPartitionBarrier>,
        change: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<Self> {
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        let file = options().write(true).open(dir.join(NAME))?;
        if Self::read_from(dir, &file)? != self {
            return Err(CHANGED);
        }
        let mut next = self;
        change(&mut next)?;
        // A failed sync can leave new bytes visible through the page cache.
        // Fence a separate restriction first. Reopening may only clear it
        // after a new, independently authorized open generation is durable.
        let change_marker =
            |create: bool, expected: Option<(u64, u64)>| -> Result<Option<(u64, u64)>> {
                lock.verify_partition(dir)?;
                let parent = options().open(dir)?;
                let mut created = None;
                let mut update = || {
                    if closing_entry(dir)? != expected {
                        return Err(CHANGED);
                    }
                    if create {
                        let entry = options()
                            .write(true)
                            .create_new(true)
                            .open(dir.join(CLOSING))?;
                        let meta = entry.metadata()?;
                        if closing_entry(dir)? != Some((meta.dev(), meta.ino())) {
                            return Err(CHANGED);
                        }
                        created = Some(entry);
                    } else {
                        fs::remove_file(dir.join(CLOSING))?;
                    }
                    Ok(())
                };
                if let Some(barrier) = retiring {
                    barrier.retire_activation_directory(lock, &parent, update)?;
                } else {
                    update()?;
                    crate::sync_storage_metadata(&parent, dir, true)?;
                }
                #[cfg(test)]
                if create && REPLACE_CLOSING.with(|flag| flag.replace(false)) {
                    fs::rename(dir.join(CLOSING), dir.join("displaced"))?;
                    options()
                        .write(true)
                        .create_new(true)
                        .open(dir.join(CLOSING))?;
                }
                lock.verify_partition(dir)?;
                let current = closing_entry(dir)?;
                if let Some(entry) = created {
                    use std::os::fd::IntoRawFd;
                    let meta = entry.metadata()?;
                    let expected = Some((meta.dev(), meta.ino()));
                    nix::unistd::close(entry.into_raw_fd()).map_err(|_| CHANGED)?;
                    if current != expected {
                        return Err(CHANGED);
                    }
                }
                if current.is_some() != create {
                    return Err(CHANGED);
                }
                Ok(current)
            };
        if !next.open {
            if next.closing.is_some() {
                return Err(CHANGED);
            }
            next.closing = change_marker(true, None)?;
        }
        next.persist(
            lock,
            dir,
            &file,
            SIZE as u64,
            retiring.map(|barrier| (barrier, lock)),
        )?;
        if next.closing.is_some() {
            // The activation bytes and proof have already been synced and
            // checked. Only this exact marker can be retired.
            next.closing = change_marker(false, next.closing)?;
            if Self::read_from(dir, &file)? != next {
                return Err(CHANGED);
            }
        }
        Ok(next)
    }

    fn settle_interrupted_prestart(
        self,
        lock: &Arc<PartitionWriterLock>,
        enrollment: Digest32,
        signed_permit: Digest32,
    ) -> Result<Self> {
        let dir = lock.path().parent().ok_or(INVALID)?;
        lock.verify_partition(dir)?;
        if self.generation != 0 || self.open || self.closing.is_none() {
            return Err(CHANGED);
        }
        let file = options().write(true).open(dir.join(NAME))?;
        if Self::read_from(dir, &file)? != self {
            return Err(CHANGED);
        }
        let mut next = self;
        next.enrollment = enrollment;
        next.permit = signed_permit;
        next.persist(lock, dir, &file, SIZE as u64, None)?;
        let parent = options().open(dir)?;
        if closing_entry(dir)? != next.closing {
            return Err(CHANGED);
        }
        fs::remove_file(dir.join(CLOSING))?;
        crate::sync_storage_metadata(&parent, dir, true)?;
        next.closing = None;
        if Self::read_from(dir, &file)? != next {
            return Err(CHANGED);
        }
        lock.verify_partition(dir)?;
        Ok(next)
    }

    /// Persist the open generation while its admission is still held back.
    /// The owner must release this ticket before publishing any ingress.
    pub fn stage_before_ingress(
        self,
        lock: Arc<PartitionWriterLock>,
        stops: Digest32,
        signed_permit: Digest32,
    ) -> Result<StagedRawWriter> {
        let previously_clean = !self.unsettled();
        let armed = self.arm(lock, stops, signed_permit)?;
        Ok(StagedRawWriter {
            previously_clean,
            armed,
        })
    }

    /// Consume the inspected cut after verifying the signed decision.
    /// The durable open generation precedes any admission of new ingress.
    pub fn arm(
        self,
        lock: Arc<PartitionWriterLock>,
        stops: Digest32,
        signed_permit: Digest32,
    ) -> Result<ArmedRawWriter> {
        if signed_permit == [0; 32] || self.required_permit(stops)? != signed_permit {
            return Err(DcqError::HardStop(
                "market raw activation requires signed requalification",
            ));
        }
        let record = self.transition(&lock, None, |s| {
            s.generation = s.generation.checked_add(1).ok_or(INVALID)?;
            s.open = true;
            s.prior_stops = stops;
            s.permit = signed_permit;
            Ok(())
        })?;
        Ok(ArmedRawWriter { record, lock })
    }
}

/// An open generation whose ingress has never been released. A crash
/// or an unproved abort keeps it open. Cancellation consumes the ticket
/// and preserves the new generation number and the signed decision.
#[must_use]
pub struct StagedRawWriter {
    previously_clean: bool,
    armed: ArmedRawWriter,
}

impl StagedRawWriter {
    /// Consume once at the feed publication boundary.
    pub fn release(self) -> ArmedRawWriter {
        self.armed
    }

    /// The owner proved that the market producer never received a sender,
    /// the recovered cursors match and the incident prefixes did not change.
    pub fn cancel_unused(self, current_stops: Digest32) -> Result<()> {
        if !self.previously_clean || self.armed.record.prior_stops != current_stops {
            return Err(DcqError::HardStop("unproven writer cannot cancel startup"));
        }
        self.armed.persist_retirement(None)
    }
}

/// Only the writer that armed this generation can retire it. Dropping the
/// handle leaves the durable stop in effect.
#[must_use]
#[derive(Debug)]
pub struct ArmedRawWriter {
    record: RawWriterActivation,
    lock: Arc<PartitionWriterLock>,
}

impl ArmedRawWriter {
    /// Permit an in-process replacement preflight to inspect its own
    /// still-open generation. This cannot authorize a new writer.
    pub fn active_permit(
        &self,
        retained: &RawWriterActivation,
        stops: Digest32,
    ) -> Option<Digest32> {
        (&self.record == retained && self.record.prior_stops == stops).then_some(self.record.permit)
    }

    /// Invoke only after affirmative per-route drain evidence and worker joins.
    pub fn finish_registered_drain(self, barriers: &[crate::LinuxPartitionBarrier]) -> Result<()> {
        let mut matching = barriers.iter().filter(|b| b.owns_writer(&self.lock));
        let barrier = matching.next().ok_or(CHANGED)?;
        if matching.next().is_some() {
            return Err(CHANGED);
        }
        self.persist_retirement(Some(barrier))
    }

    #[cfg(test)]
    fn finish_drain(self) -> Result<()> {
        self.persist_retirement(None)
    }

    fn persist_retirement(self, retiring: Option<&crate::LinuxPartitionBarrier>) -> Result<()> {
        self.record
            .transition(&self.lock, retiring, |s| {
                s.open = false;
                Ok(())
            })
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(dir: &Path) -> Arc<PartitionWriterLock> {
        Arc::new(PartitionWriterLock::acquire(dir).unwrap())
    }

    #[test]
    fn first_open_receipt_rejects_the_same_permit_after_clean_restart() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let generation = "ab".repeat(32);
        let permit =
            RawWriterActivation::planned_generation_permit(&path, &generation, [0; 32]).unwrap();
        let initial = RawWriterActivation::enroll_or_verify_for_generation(
            &lock,
            &generation,
            [0; 32],
            permit,
        )
        .unwrap();
        let read = || RawWriterActivation::inspect(&path).unwrap();
        let digest = || Digest32::from(Sha256::digest(fs::read(path.join(NAME)).unwrap()));
        let check = || read().verify_first_open_receipt(&generation, permit, digest());
        assert!(check().is_err());
        let first = initial.arm(lock.clone(), [0; 32], permit).unwrap();
        check().unwrap();
        assert!(read()
            .verify_first_open_receipt(&generation, permit, [0; 32])
            .is_err());
        assert!(read()
            .verify_first_open_receipt(&generation, [2; 32], digest())
            .is_err());
        assert!(read()
            .verify_first_open_receipt(&"ad".repeat(32), permit, digest())
            .is_err());
        first.finish_drain().unwrap();
        assert!(check().is_err());
        let next = read().arm(lock, [0; 32], permit).unwrap();
        assert!(read().unsettled());
        read()
            .verify_generation_receipt(&generation, [0; 32], permit)
            .unwrap();
        assert!(check().is_err());
        next.finish_drain().unwrap();
    }

    #[test]
    fn second_open_receipt_requires_the_unsettled_first_opening_and_replacement_grant() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let generation = "ab".repeat(32);
        let zero = [0; 32];
        let permit =
            RawWriterActivation::planned_generation_permit(&path, &generation, zero).unwrap();
        let initial =
            RawWriterActivation::enroll_or_verify_for_generation(&lock, &generation, zero, permit)
                .unwrap();
        let read = || RawWriterActivation::inspect(&path).unwrap();
        let digest = || Digest32::from(Sha256::digest(fs::read(path.join(NAME)).unwrap()));
        let first = initial.arm(lock.clone(), zero, permit).unwrap();
        let previous = digest();
        drop(first);
        let replacement = read().required_permit(zero).unwrap();
        assert_ne!(replacement, permit);
        let check =
            || read().verify_second_open_receipt(&generation, previous, replacement, digest());
        assert!(check().is_err());
        let second = read().arm(lock.clone(), zero, replacement).unwrap();
        check().unwrap();
        assert!(read()
            .verify_first_open_receipt(&generation, replacement, digest())
            .is_err());
        for (enrollment, prior, grant, record) in [
            ("cd".repeat(32), previous, replacement, digest()),
            (generation.clone(), digest(), replacement, digest()),
            (generation.clone(), previous, permit, digest()),
            (generation.clone(), previous, replacement, previous),
        ] {
            assert!(read()
                .verify_second_open_receipt(&enrollment, prior, grant, record)
                .is_err());
        }
        second.finish_drain().unwrap();
        assert!(check().is_err());
        let third = read().arm(lock, zero, replacement).unwrap();
        assert!(check().is_err());
        third.finish_drain().unwrap();
    }

    #[test]
    fn substituted_close_entry_cannot_publish_a_clean_generation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let owner = locked(&path);
        let record = RawWriterActivation::enroll(&owner, [3; 32]).unwrap();
        let permit = record.required_permit([0; 32]).unwrap();
        let ticket = record.arm(owner, [0; 32], permit).unwrap();
        REPLACE_CLOSING.with(|flag| flag.set(true));
        assert!(ticket.finish_drain().is_err());
        let reopened = RawWriterActivation::inspect(&path).unwrap();
        assert!(reopened.open && reopened.closing.is_some());
        assert_ne!(reopened.required_permit([0; 32]).unwrap(), permit);
        assert!(path.join("displaced").exists());
        assert!(path.join(CLOSING).exists());
    }

    #[test]
    fn failed_activation_sync_cannot_reuse_the_visible_clean_permit_after_reopen() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let stops = [9; 32];
        let record = RawWriterActivation::enroll(&lock, [7; 32]).unwrap();
        let prior = record.required_permit(stops).unwrap();
        let ticket = record.arm(lock.clone(), stops, prior).unwrap();
        FAIL_CLOSE_AFTER_WRITE.with(|fail| fail.set(true));
        assert!(
            matches!(ticket.finish_drain(),Err(DcqError::Io(e)) if e.raw_os_error()==Some(nix::libc::EIO))
        );
        assert_eq!(fs::read(path.join(NAME)).unwrap()[7], 0);
        drop(lock);
        let lock = locked(&path);
        let read = || RawWriterActivation::inspect(&path).unwrap();
        assert!(read().unsettled());
        assert!(read().arm(lock.clone(), stops, prior).is_err());
        let fresh = read().required_permit(stops).unwrap();
        assert_ne!(prior, fresh);
        crate::validate_partition_metadata_namespace(&path, true, true, true, true).unwrap();
        let alias = root.path().join("alias");
        fs::hard_link(path.join(CLOSING), &alias).unwrap();
        assert!(RawWriterActivation::inspect(&path).is_err());
        fs::remove_file(alias).unwrap();
        let authorized = read().arm(lock.clone(), stops, fresh).unwrap();
        assert!(read().unsettled());
        assert!(!path.join(CLOSING).exists());
        authorized.finish_drain().unwrap();
        assert!(!read().unsettled());
        assert_eq!(read().required_permit(stops).unwrap(), fresh);
        assert_eq!(read().generation, 2);
    }

    #[test]
    fn prospective_permit_is_read_only_and_exactly_enrolls_once() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let enrollment = [0x71; 32];
        let stops = [0x29; 32];
        let permit =
            RawWriterActivation::prospective_initial_permit(&lock, enrollment, stops).unwrap();
        assert!(!path.join(NAME).exists());
        assert!(!path.join(CLOSING).exists());

        let mut wrong = permit;
        wrong[0] ^= 1;
        assert!(RawWriterActivation::enroll_for_permit(&lock, enrollment, stops, wrong).is_err());
        assert!(!path.join(NAME).exists());
        assert!(!path.join(CLOSING).exists());

        let record =
            RawWriterActivation::enroll_for_permit(&lock, enrollment, stops, permit).unwrap();
        assert_eq!(record.permit, permit);
        assert_eq!(record.required_permit(stops).unwrap(), permit);
        assert_eq!(RawWriterActivation::inspect(&path).unwrap(), record);
        assert!(RawWriterActivation::prospective_initial_permit(&lock, enrollment, stops).is_err());
    }

    #[test]
    fn first_enrollment_sync_failure_cannot_publish_partial_bytes_or_skip_retry_sync() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let generation = "ab".repeat(32);
        let permit =
            RawWriterActivation::prospective_generation_permit(&lock, &generation, [0; 32])
                .unwrap();
        let enroll = || {
            RawWriterActivation::enroll_or_verify_for_generation(
                &lock,
                &generation,
                [0; 32],
                permit,
            )
        };
        FAIL_FIRST_WRITE.with(|fail| fail.set(true));
        assert!(enroll().is_err());
        assert!(
            !RawWriterActivation::present(&path).unwrap(),
            "the first write left an unconfirmed public name"
        );
        for _ in 0..2 {
            FAIL_FIRST_DIRECTORY_SYNC.with(|fail| fail.set(true));
            assert!(enroll().is_err(), "a retry skipped the parent sync");
            assert_eq!(RawWriterActivation::inspect(&path).unwrap().permit, permit);
        }
        let first = enroll().unwrap();
        assert_eq!(first, enroll().unwrap());
        assert_eq!(first.durable_permit([0; 32]).unwrap(), permit);
    }

    #[test]
    fn generation_enrollment_persists_exact_permit_and_allows_only_prestart_retry() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let generation = "ab".repeat(32);
        let enrollment = raw_writer_generation_enrollment(&generation).unwrap();
        let stops = [0x31; 32];
        let permit =
            RawWriterActivation::prospective_initial_permit(&lock, enrollment, stops).unwrap();
        let first =
            RawWriterActivation::enroll_or_verify_for_generation(&lock, &generation, stops, permit)
                .unwrap();
        let retry =
            RawWriterActivation::enroll_or_verify_for_generation(&lock, &generation, stops, permit)
                .unwrap();
        assert_eq!(first, retry);
        assert_eq!(first.generation_permit(&generation, stops).unwrap(), permit);
        assert!(first.generation_permit(&"cd".repeat(32), stops).is_err());
        assert!(RawWriterActivation::enroll_or_verify_for_generation(
            &lock,
            &generation,
            stops,
            [0x42; 32],
        )
        .is_err());

        let changed_stops = [0x32; 32];
        let changed_permit =
            RawWriterActivation::prospective_generation_permit(&lock, &generation, changed_stops)
                .unwrap();
        FAIL_PRESTART_AFTER_WRITE.with(|fail| fail.set(true));
        assert!(RawWriterActivation::enroll_or_verify_for_generation(
            &lock,
            &generation,
            changed_stops,
            changed_permit,
        )
        .is_err());
        let interrupted = RawWriterActivation::inspect(&path).unwrap();
        assert!(interrupted.closing.is_some());
        assert!(interrupted.durable_permit(changed_stops).is_err());
        assert_eq!(
            RawWriterActivation::prospective_generation_permit(&lock, &generation, changed_stops,)
                .unwrap(),
            changed_permit
        );
        let refreshed = RawWriterActivation::enroll_or_verify_for_generation(
            &lock,
            &generation,
            changed_stops,
            changed_permit,
        )
        .unwrap();
        assert_eq!(
            refreshed
                .generation_permit(&generation, changed_stops)
                .unwrap(),
            changed_permit
        );

        let successor = "cd".repeat(32);
        let successor_permit =
            RawWriterActivation::prospective_generation_permit(&lock, &successor, changed_stops)
                .unwrap();
        let replaced = RawWriterActivation::enroll_or_verify_for_generation(
            &lock,
            &successor,
            changed_stops,
            successor_permit,
        )
        .unwrap();
        assert_eq!(
            replaced
                .generation_permit(&successor, changed_stops)
                .unwrap(),
            successor_permit
        );
        assert!(replaced
            .generation_permit(&generation, changed_stops)
            .is_err());
    }

    #[test]
    fn abort_before_ingress_consumes_only_a_proven_unused_clean_generation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let read = || RawWriterActivation::inspect(&path).unwrap();
        let initial = RawWriterActivation::enroll(&lock, [21; 32]).unwrap();
        let absent = [0; 32];
        let permit = initial.required_permit(absent).unwrap();
        let ticket = initial
            .stage_before_ingress(lock.clone(), absent, permit)
            .unwrap();
        assert!(read().unsettled());
        ticket.cancel_unused(absent).unwrap();
        assert!(!read().unsettled());
        assert_eq!(read().generation, 1);
        let second = read()
            .stage_before_ingress(lock.clone(), absent, permit)
            .unwrap();
        assert!(second.cancel_unused([42; 32]).is_err());
        assert!(read().unsettled());
        let next = read().required_permit(absent).unwrap();
        assert_ne!(next, permit);
        let third = read()
            .stage_before_ingress(lock.clone(), absent, next)
            .unwrap();
        assert!(third.cancel_unused(absent).is_err());
        assert_eq!(read().generation, 3);
        assert!(read().unsettled());
        let renewed = read().required_permit(absent).unwrap();
        read()
            .stage_before_ingress(lock.clone(), absent, renewed)
            .unwrap()
            .release()
            .finish_drain()
            .unwrap();
        assert!(!read().unsettled());
    }

    #[test]
    fn every_interrupted_writer_requires_distinct_authority_even_without_incident_files() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let read = || RawWriterActivation::inspect(&path).unwrap();
        assert!(RawWriterActivation::inspect(&path).is_err());
        let initial = RawWriterActivation::enroll(&lock, [32; 32]).unwrap();
        assert!(RawWriterActivation::enroll(&lock, [32; 32]).is_err());
        assert_eq!(fs::metadata(lock.path()).unwrap().len(), 0);
        let absent = [0; 32];
        let first = initial.required_permit(absent).unwrap();
        let drained = initial.arm(lock.clone(), absent, first).unwrap();
        assert!(read().unsettled());
        drained.finish_drain().unwrap();
        assert!(!read().unsettled());
        assert_eq!(read().required_permit(absent).unwrap(), first);
        let mut permit = first;
        let mut evidence = absent;
        for turn in 1..=4 {
            let saved = read();
            let owner = read().arm(lock.clone(), evidence, permit).unwrap();
            assert!(saved.arm(lock.clone(), evidence, permit).is_err());
            drop(owner);
            if turn >= 2 {
                evidence = [turn; 32];
            }
            assert!(read().unsettled());
            assert!(read().arm(lock.clone(), evidence, permit).is_err());
            let next = read().required_permit(evidence).unwrap();
            assert_ne!(permit, next);
            permit = next;
        }
        let owner = read().arm(lock.clone(), evidence, permit).unwrap();
        assert!(read().required_permit(absent).is_err());
        owner.finish_drain().unwrap();
        assert_eq!(read().required_permit(evidence).unwrap(), permit);
        assert!(read().required_permit([2; 32]).is_err());
        crate::validate_partition_metadata_namespace(&path, true, true, true, true).unwrap();
    }

    #[test]
    fn raw_activation_rejects_aliased_replaced_torn_missing_and_foreign_records() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node-a/raw/md.EXAMPLE.market/p1/n1");
        let lock = locked(&path);
        let original = RawWriterActivation::enroll(&lock, [32; 32]).unwrap();
        let permit = original.required_permit([0; 32]).unwrap();
        let file = path.join(NAME);
        let bytes = fs::read(&file).unwrap();
        for suffix in [
            "node-b/raw/md.EXAMPLE.market/p1/n1",
            "node-a/candidate/md.EXAMPLE.market/p1/n1",
            "node-a/raw/mdctl.EXAMPLE.market/p1/n1",
            "node-a/raw/md.EXAMPLE.book/p1/n1",
        ] {
            let other = root.path().join(suffix);
            let _other_lock = locked(&other);
            fs::write(other.join(NAME), &bytes).unwrap();
            assert!(
                crate::validate_partition_metadata_namespace(&other, true, true, true, true)
                    .is_err()
            );
        }
        let alias = root.path().join("alias");
        fs::hard_link(&file, &alias).unwrap();
        assert!(RawWriterActivation::inspect(&path).is_err());
        fs::remove_file(&alias).unwrap();
        fs::rename(&file, &alias).unwrap();
        assert!(RawWriterActivation::inspect(&path).is_err());
        std::os::unix::fs::symlink(&alias, &file).unwrap();
        assert!(RawWriterActivation::inspect(&path).is_err());
        fs::remove_file(&file).unwrap();
        fs::write(&file, &bytes).unwrap();
        assert!(original.arm(lock.clone(), [0; 32], permit).is_err());
        for at in [0, 7, 8, 40, 67, 85, 121, 161] {
            let mut corrupt = bytes.clone();
            corrupt[at] ^= 1;
            fs::write(&file, corrupt).unwrap();
            assert!(RawWriterActivation::inspect(&path).is_err());
        }
        fs::write(&file, &bytes[..SIZE - 1]).unwrap();
        assert!(RawWriterActivation::inspect(&path).is_err());
    }
}
