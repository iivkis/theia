//! Bounded two-slot snapshot publication under one machine owner.
//! The parent directory must be pre-created and protected by that owner.
//! Used by the native DNS actor; directory trust and system crash durability
//! are the responsibility of the platform owner.
use super::{Error, Family, Ledger, Target};
use crate::{bounded_input, config};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    net::IpAddr,
    path::{Path, PathBuf},
};

const LIMIT: u64 = 1024 * 1024; // Existing guarded trust writer's bound.
const FLOOR_LIMIT: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    Ledger(Error),
    Storage,
    RecoveryRequired,
}
impl From<Error> for StoreError {
    fn from(error: Error) -> Self {
        Self::Ledger(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    version: u8,
    lineage: [u8; 32],
    sequence: u64,
    digest: [u8; 32],
}
impl Floor {
    fn slot(&self) -> usize {
        (self.sequence % 2) as usize
    }
    fn encode(&self) -> Result<String, StoreError> {
        toml::to_string(self).map_err(|_| StoreError::Storage)
    }
    fn parse(bytes: &[u8], lineage: [u8; 32]) -> Result<Self, StoreError> {
        let value: Self =
            toml::from_str(std::str::from_utf8(bytes).map_err(|_| StoreError::RecoveryRequired)?)
                .map_err(|_| StoreError::RecoveryRequired)?;
        if value.version != 1
            || lineage == [0; 32]
            || value.lineage != lineage
            || value.encode()?.as_bytes() != bytes
        {
            return Err(StoreError::RecoveryRequired);
        }
        Ok(value)
    }
}

fn read_optional(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => bounded_input::read_state(path, limit)
            .map(|bytes| Some(bytes.to_vec()))
            .map_err(|_| StoreError::RecoveryRequired),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(StoreError::RecoveryRequired),
    }
}
fn read_required(path: &Path, limit: u64) -> Result<Vec<u8>, StoreError> {
    read_optional(path, limit)?.ok_or(StoreError::RecoveryRequired)
}
fn write(path: &Path, bytes: &[u8], expected: Option<&[u8]>) -> Result<(), StoreError> {
    if bytes.len() as u64 > LIMIT {
        return Err(StoreError::Ledger(Error::Exhausted));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| StoreError::Storage)?;
    config::guarded_trust_write(path, text, expected).map_err(|_| StoreError::RecoveryRequired)
}

struct Paths {
    floor: PathBuf,
    slots: [PathBuf; 2],
}
impl Paths {
    fn lock(root: &Path) -> Result<(Self, File), StoreError> {
        // Canonicalization rejects aliases for the cooperating lock only;
        // it cannot replace native service ACL/reparse/volume validation.
        let root = fs::canonicalize(root).map_err(|_| StoreError::Storage)?;
        if !root.is_dir() || !bounded_input::explicit_file_path(&root.join("owner")) {
            return Err(StoreError::Storage);
        }
        let lock = config::editor_lock(&root.join("ledger-owner"))
            .map_err(|_| StoreError::RecoveryRequired)?;
        Ok((
            Self {
                floor: root.join("ledger-floor.toml"),
                slots: [root.join("ledger-0.toml"), root.join("ledger-1.toml")],
            },
            lock,
        ))
    }

    fn load(&self, lineage: [u8; 32]) -> Result<(Floor, Vec<u8>, Ledger), StoreError> {
        let raw = read_required(&self.floor, FLOOR_LIMIT)?;
        let floor = Floor::parse(&raw, lineage)?;
        let bytes = read_required(&self.slots[floor.slot()], LIMIT)?;
        let ledger = Ledger::restore(&bytes, lineage, floor.digest)
            .map_err(|_| StoreError::RecoveryRequired)?;
        Ok((floor, raw, ledger))
    }
}

/// A single cooperating writer holds the lock for its whole lifetime.
/// DNS must not publish the proposed address before allocate succeeds.
/// Recovery after uncertainty requires closing this instance and loading
/// the durable floor again; no fallback to the other slot or a fresh pool.
pub struct Store {
    paths: Paths,
    _owner: File,
    floor: Floor,
    floor_bytes: Vec<u8>,
    ledger: Ledger,
    failed: bool,
}
impl Store {
    /// Offline compatibility check under the caller's exclusive machine
    /// lease. Does not create locks, enroll, advance the floor or write slots.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn verify_snapshot(root: &Path, lineage: [u8; 32]) -> Result<(), StoreError> {
        let paths = Paths {
            floor: root.join("ledger-floor.toml"),
            slots: [root.join("ledger-0.toml"), root.join("ledger-1.toml")],
        };
        paths.load(lineage).map(|_| ())
    }

    /// Explicit new lineage; any prior or partial state prevents enrollment.
    pub fn enroll(root: &Path, lineage: [u8; 32]) -> Result<Self, StoreError> {
        let (paths, owner) = Paths::lock(root)?;
        if read_optional(&paths.floor, FLOOR_LIMIT)?.is_some()
            || read_optional(&paths.slots[0], LIMIT)?.is_some()
            || read_optional(&paths.slots[1], LIMIT)?.is_some()
        {
            return Err(StoreError::RecoveryRequired);
        }
        let ledger = Ledger::new(lineage)?;
        let floor = Floor {
            version: 1,
            lineage,
            sequence: 0,
            digest: ledger.digest()?,
        };
        let snapshot = ledger.encode()?;
        write(&paths.slots[0], &snapshot, None)?;
        Ledger::restore(
            &read_required(&paths.slots[0], LIMIT)?,
            lineage,
            floor.digest,
        )?;
        write(&paths.floor, floor.encode()?.as_bytes(), None)?;
        Self::load(paths, owner, lineage)
    }

    /// Missing or invalid floor is always an error, never implicit enrollment.
    pub fn open(root: &Path, lineage: [u8; 32]) -> Result<Self, StoreError> {
        let (paths, owner) = Paths::lock(root)?;
        Self::load(paths, owner, lineage)
    }

    fn load(paths: Paths, owner: File, lineage: [u8; 32]) -> Result<Self, StoreError> {
        let (floor, floor_bytes, ledger) = paths.load(lineage)?;
        Ok(Self {
            paths,
            _owner: owner,
            floor,
            floor_bytes,
            ledger,
            failed: false,
        })
    }

    fn check(&mut self) -> Result<(), StoreError> {
        if self.failed {
            return Err(StoreError::RecoveryRequired);
        }
        match self.paths.load(self.floor.lineage) {
            Ok((floor, raw, _)) if floor == self.floor && raw == self.floor_bytes => Ok(()),
            _ => {
                self.failed = true;
                Err(StoreError::RecoveryRequired)
            }
        }
    }

    pub fn target(&mut self, ip: IpAddr) -> Result<Target<'_>, StoreError> {
        self.check()?;
        Ok(self.ledger.target(ip))
    }

    pub fn allocate(&mut self, family: Family, name: &str) -> Result<IpAddr, StoreError> {
        self.check()?;
        if let Some(ip) = self.ledger.lookup(family, name) {
            return Ok(ip);
        }
        let (next, ip) = self.ledger.propose(family, name)?;
        self.ledger.accepts_successor(self.floor.digest, &next)?;
        let bytes = next.encode()?;
        if bytes.len() as u64 > LIMIT {
            return Err(StoreError::Ledger(Error::Exhausted));
        }
        let floor = Floor {
            version: 1,
            lineage: self.floor.lineage,
            sequence: self
                .floor
                .sequence
                .checked_add(1)
                .ok_or(StoreError::Ledger(Error::Exhausted))?,
            digest: next.digest()?,
        };
        // Any IO failure or CAS uncertainty latches failure. The active slot
        // is not modified until after its successor has become the floor.
        let result = self.publish(&floor, &bytes);
        match result {
            Ok(raw) => {
                self.floor = floor;
                self.floor_bytes = raw;
                self.ledger = next;
                Ok(ip)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }

    fn publish(&self, floor: &Floor, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
        let inactive = &self.paths.slots[floor.slot()];
        let previous = read_optional(inactive, LIMIT)?;
        write(inactive, bytes, previous.as_deref())?;
        Ledger::restore(
            &read_required(inactive, LIMIT)?,
            floor.lineage,
            floor.digest,
        )
        .map_err(|_| StoreError::RecoveryRequired)?;
        let raw = floor.encode()?;
        write(&self.paths.floor, raw.as_bytes(), Some(&self.floor_bytes))?;
        let (observed, observed_bytes, _) = self.paths.load(floor.lineage)?;
        if observed != *floor || observed_bytes != raw.as_bytes() {
            return Err(StoreError::RecoveryRequired);
        }
        Ok(observed_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "theia-tun-store-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn durable_aliases_and_exclusive_writer() {
        let dir = Fixture::new();
        assert!(Store::open(&dir.0, [1; 32]).is_err());
        let mut store = Store::enroll(&dir.0, [1; 32]).unwrap();
        assert!(Store::open(&dir.0, [1; 32]).is_err());
        let a = store.allocate(Family::V4, "a.example").unwrap();
        let b = store.allocate(Family::V4, "b.example").unwrap();
        let c = store.allocate(Family::V6, "a.example").unwrap();
        assert_ne!(a, b);
        drop(store);
        assert!(Store::open(&dir.0, [2; 32]).is_err());
        assert!(Store::enroll(&dir.0, [1; 32]).is_err());
        let mut restored = Store::open(&dir.0, [1; 32]).unwrap();
        assert_eq!(restored.allocate(Family::V4, "a.example").unwrap(), a);
        assert_eq!(restored.target(b).unwrap(), Target::Mapped("b.example"));
        assert_eq!(restored.target(c).unwrap(), Target::Mapped("a.example"));
    }

    #[test]
    fn staged_snapshot_not_authoritative_until_floor_commit() {
        let dir = Fixture::new();
        let mut store = Store::enroll(&dir.0, [3; 32]).unwrap();
        let old = store.allocate(Family::V4, "old.example").unwrap();
        let (next, staged) = store.ledger.propose(Family::V4, "staged.example").unwrap();
        let inactive = &store.paths.slots[1 - store.floor.slot()];
        let previous = read_optional(inactive, LIMIT).unwrap();
        write(inactive, &next.encode().unwrap(), previous.as_deref()).unwrap();
        drop(store); // simulated crash before floor commit
        let mut restored = Store::open(&dir.0, [3; 32]).unwrap();
        assert_eq!(restored.target(old).unwrap(), Target::Mapped("old.example"));
        assert_eq!(restored.target(staged).unwrap(), Target::Unassigned);
        assert_eq!(
            restored.allocate(Family::V4, "next.example").unwrap(),
            staged
        );
    }

    #[test]
    fn missing_active_slot_never_falls_back_and_failure_is_latched() {
        let dir = Fixture::new();
        let mut store = Store::enroll(&dir.0, [4; 32]).unwrap();
        let ip = store.allocate(Family::V4, "a.example").unwrap();
        let active = store.paths.slots[store.floor.slot()].clone();
        let saved = read_required(&active, LIMIT).unwrap();
        fs::remove_file(&active).unwrap();
        assert_eq!(store.target(ip), Err(StoreError::RecoveryRequired));
        write(&active, &saved, None).unwrap();
        assert_eq!(store.target(ip), Err(StoreError::RecoveryRequired));
        drop(store);
        fs::remove_file(&active).unwrap();
        assert!(Store::open(&dir.0, [4; 32]).is_err());
        assert!(Store::enroll(&dir.0, [4; 32]).is_err());
    }
}
