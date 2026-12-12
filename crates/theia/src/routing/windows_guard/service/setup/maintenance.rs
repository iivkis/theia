//! Explicit local binary maintenance, separate from first-install Repair.
//! The fixed service and protected machine data are never reset. The caller
//! runs the exact reviewed client image; no downloader or arbitrary path.
use super::{
    atomic_image_rename, denied, digest, hash, hex, installation, protected_image_hash, staging,
    verify_installed_layout, verify_package, EXIT_CHANGED, EXIT_CONFLICT, EXIT_INSTALL, MAX_CONFIG,
    MAX_IMAGE,
};
use installation::{
    ServiceHandle, RETIRED, RETIRED_DLL, RETIRED_IMAGE, UPDATE_BACKUP, UPDATE_NEW, UPDATE_PENDING,
};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use windows_sys::Win32::System::Services::SERVICE_STOPPED;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Update,
    Uninstall,
    Reinstall,
}
impl Operation {
    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "update" => Some(Self::Update),
            "uninstall" => Some(Self::Uninstall),
            "reinstall" => Some(Self::Reinstall),
            _ => None,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Update => "update",
            Self::Uninstall => "uninstall",
            Self::Reinstall => "reinstall",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    old: [u8; 32],
    new: [u8; 32],
    state: [u8; 32],
}
impl Pending {
    fn encode(self) -> String {
        format!(
            "theia-update-v1 {} {} {}",
            hex(self.old),
            hex(self.new),
            hex(self.state)
        )
    }
    fn parse(text: &str) -> Option<Self> {
        let mut fields = text.split(' ');
        if fields.next()? != "theia-update-v1" {
            return None;
        }
        let value = Self {
            old: digest(fields.next()?)?,
            new: digest(fields.next()?)?,
            state: digest(fields.next()?)?,
        };
        (value.old != value.new && value.encode() == text).then_some(value)
    }
    fn confirmation(self, operation: Operation) -> [u8; 32] {
        hash(
            format!(
                "theia-maintenance-v1 {} {}",
                operation.name(),
                self.encode()
            )
            .as_bytes(),
        )
    }
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = staging::protected_file(path)?;
    let len = file.metadata()?.len();
    if len > limit {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(denied());
    }
    Ok(bytes)
}
fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = super::super::machine_file(path, false)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if read(path, bytes.len() as u64)? != bytes {
        return Err(denied());
    }
    Ok(())
}
// Under the exact update marker and exclusive lease, a short write is
// recoverable only when every byte already present is an exact prefix of
// the approved content. Never replace a different or oversized object.
fn incomplete_prefix(existing: &[u8], expected: &[u8]) -> bool {
    existing.len() < expected.len() && expected.starts_with(existing)
}
fn ensure_file(path: &Path, bytes: &[u8], expected: [u8; 32]) -> io::Result<()> {
    if hash(bytes) != expected {
        return Err(denied());
    }
    if exists(path)? {
        let prior = read(path, MAX_IMAGE)?;
        if prior == bytes {
            return Ok(());
        }
        if !incomplete_prefix(&prior, bytes) {
            return Err(denied());
        }
        fs::remove_file(path)?;
    }
    create(path, bytes)?;
    if protected_image_hash(path)? != expected {
        return Err(denied());
    }
    Ok(())
}

fn stopped() -> io::Result<()> {
    if crate::windows_mode::recovery_pending()? {
        return Err(denied());
    }
    let status = ServiceHandle::open_for_status()?.status()?;
    if status.dwCurrentState != SERVICE_STOPPED || status.dwProcessId != 0 {
        return Err(denied());
    }
    Ok(())
}

// Bind the exact saved machine state without opening a writer, resetting
// enrollment, touching lock files, or interpreting unrelated root objects.
fn state_digest(root: &Path) -> io::Result<[u8; 32]> {
    state_digest_with_driver(root, &root.join("wintun.dll"))
}
fn state_digest_with_driver(root: &Path, driver: &Path) -> io::Result<[u8; 32]> {
    let mut entries = Vec::new();
    for (name, limit) in [
        ("anti-dpi.toml", MAX_CONFIG),
        ("install.toml", 4096),
        ("wintun.dll", 16 * 1024 * 1024),
    ] {
        let path = if name == "wintun.dll" {
            driver.to_owned()
        } else {
            root.join(name)
        };
        entries.push((name.to_owned(), hash(&read(&path, limit)?)));
    }
    let ledger = root.join("ledger");
    let _ledger = installation::protected(&ledger, true)?;
    for item in fs::read_dir(&ledger)? {
        let item = item?;
        let name = item.file_name().into_string().map_err(|_| denied())?;
        if entries.len() >= 32 {
            return Err(denied());
        }
        entries.push((
            format!("ledger/{name}"),
            hash(&read(&item.path(), MAX_CONFIG)?),
        ));
    }
    for item in fs::read_dir(root)? {
        let item = item?;
        let name = item.file_name().into_string().map_err(|_| denied())?;
        if name.starts_with(".anti-dpi-floor-") && name.ends_with(".tun.toml") {
            if entries.len() >= 32 {
                return Err(denied());
            }
            entries.push((name, hash(&read(&item.path(), MAX_CONFIG)?)));
        }
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut bytes = Vec::new();
    for (name, digest) in entries {
        bytes.extend_from_slice(&(name.len() as u32).to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(&digest);
    }
    Ok(hash(&bytes))
}

fn compatible_state(root: &Path, policy: &Path) -> io::Result<()> {
    use crate::anti_dpi::authority::Candidate;
    use crate::routing::tun_ledger::store::Store;
    let candidate = Candidate::read(policy).map_err(|_| denied())?;
    let ledger = root.join("ledger");
    let empty = fs::read_dir(&ledger)?.next().is_none();
    let floor_absent =
        crate::anti_dpi::authority::tun_floor_absent(policy).map_err(|_| denied())?;
    match (empty, floor_absent) {
        (true, true) => Ok(()), // installed, not yet enrolled
        (false, false) => {
            let raw = read(&root.join("install.toml"), 4096)?;
            let (_, lineage) =
                installation::parse_manifest(std::str::from_utf8(&raw).map_err(|_| denied())?)?;
            Store::verify_snapshot(&ledger, lineage).map_err(|_| denied())?;
            // Validate the existing floor without publishing or connecting.
            candidate.activate().map_err(|_| denied())?;
            Ok(())
        }
        _ => Err(denied()),
    }
}

fn reviewed(root: &Path, operation: Operation, source: [u8; 32]) -> io::Result<(Pending, bool)> {
    stopped()?;
    let marker = root.join(UPDATE_PENDING);
    let pending = exists(&marker)?;
    if pending && operation != Operation::Update {
        return Err(denied());
    }
    let (installed, policy) = verify_installed_layout(None, pending)?;
    compatible_state(root, &policy)?;
    let old = protected_image_hash(&installed)?;
    let state = state_digest(root)?;
    let review = if pending {
        let bytes = read(&marker, 256)?;
        let value = Pending::parse(std::str::from_utf8(&bytes).map_err(|_| denied())?)
            .ok_or_else(denied)?;
        if value.new != source || value.state != state || (old != value.old && old != value.new) {
            return Err(denied());
        }
        value
    } else {
        if operation == Operation::Update && old == source {
            return Err(denied());
        }
        Pending {
            old,
            new: source,
            state,
        }
    };
    stopped()?;
    Ok((review, pending))
}

fn update(root: &Path, review: Pending, pending: bool, image: &[u8]) -> io::Result<()> {
    let marker = root.join(UPDATE_PENDING);
    let source = root.join(UPDATE_NEW);
    let backup = root.join(UPDATE_BACKUP);
    let installed = root.join(super::INSTALLED_CLIENT_EXE);
    if !pending {
        create(&marker, review.encode().as_bytes())?;
    }
    let current = protected_image_hash(&installed)?;
    if current == review.old {
        let original = read(&installed, MAX_IMAGE)?;
        ensure_file(&backup, &original, review.old)?;
        ensure_file(&source, image, review.new)?;
        stopped()?;
        if state_digest(root)? != review.state || protected_image_hash(&installed)? != review.old {
            return Err(denied());
        }
        atomic_image_rename(&source, &installed)?;
    } else if current != review.new {
        return Err(denied());
    }
    // A resumed transaction can complete only the same reviewed replacement.
    // Any mismatched leftover, including an incomplete write, remains intact.
    if exists(&source)? && protected_image_hash(&source)? != review.new {
        return Err(denied());
    }
    if exists(&backup)? && protected_image_hash(&backup)? != review.old {
        return Err(denied());
    }
    let (_, policy) = verify_installed_layout(Some(review.new), true)?;
    compatible_state(root, &policy)?;
    stopped()?;
    if state_digest(root)? != review.state {
        return Err(denied());
    }
    if exists(&source)? {
        fs::remove_file(&source)?;
    }
    if exists(&backup)? {
        fs::remove_file(&backup)?;
    }
    if read(&marker, 256)? != review.encode().as_bytes() {
        return Err(denied());
    }
    fs::remove_file(marker)?;
    installation::layout_at(root).map_err(|_| denied())?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Retirement {
    image: [u8; 32],
    state: [u8; 32],
}
impl Retirement {
    fn encode(self) -> String {
        format!("theia-uninstall-v1 {} {}", hex(self.image), hex(self.state))
    }
    fn parse(text: &str) -> Option<Self> {
        let mut fields = text.split(' ');
        if fields.next()? != "theia-uninstall-v1" {
            return None;
        }
        let result = Self {
            image: digest(fields.next()?)?,
            state: digest(fields.next()?)?,
        };
        (result.encode() == text).then_some(result)
    }
}

fn service_present() -> io::Result<bool> {
    use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    if crate::windows_mode::recovery_pending()? {
        return Err(denied());
    }
    match ServiceHandle::open_for_status() {
        Ok(service) => {
            let state = service.status()?;
            if state.dwCurrentState != SERVICE_STOPPED || state.dwProcessId != 0 {
                return Err(denied());
            }
            Ok(true)
        }
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

// Exactly one of each component's canonical or retained names may exist.
// Unknown duplicates are a conflict, never overwritten or removed.
fn component(root: &Path, active: &str, retained: &str) -> io::Result<PathBuf> {
    let a = root.join(active);
    let b = root.join(retained);
    match (exists(&a)?, exists(&b)?) {
        (true, false) => Ok(a),
        (false, true) => Ok(b),
        _ => Err(denied()),
    }
}

fn retirement_review(root: &Path, op: Operation) -> io::Result<Retirement> {
    for name in [
        "setup-pending",
        installation::SETUP_STAGE_OWNER,
        UPDATE_PENDING,
        UPDATE_NEW,
        UPDATE_BACKUP,
    ] {
        if exists(&root.join(name))? {
            return Err(denied());
        }
    }
    let registered = service_present()?;
    let marker = root.join(RETIRED);
    let image = component(root, super::INSTALLED_CLIENT_EXE, RETIRED_IMAGE)?;
    let driver = component(root, "wintun.dll", RETIRED_DLL)?;
    let policy = verify_package(root, &image, &driver, None)?;
    compatible_state(root, &policy)?;
    let value = Retirement {
        image: protected_image_hash(&image)?,
        state: state_digest_with_driver(root, &driver)?,
    };
    if exists(&marker)? {
        let raw = read(&marker, 256)?;
        if Retirement::parse(std::str::from_utf8(&raw).map_err(|_| denied())?) != Some(value) {
            return Err(denied());
        }
    } else if op != Operation::Uninstall
        || !registered
        || image != root.join(super::INSTALLED_CLIENT_EXE)
        || driver != root.join("wintun.dll")
    {
        return Err(denied());
    }
    // A verified registration must never refer to a retired executable.
    if registered
        && (image != root.join(super::INSTALLED_CLIENT_EXE) || driver != root.join("wintun.dll"))
    {
        return Err(denied());
    }
    Ok(value)
}

fn move_component(root: &Path, active: &str, retained: &str, restoring: bool) -> io::Result<()> {
    let source = component(root, active, retained)?;
    let target = root.join(if restoring { active } else { retained });
    if source != target {
        let _pin = staging::protected_file(&source)?;
        drop(_pin);
        if exists(&target)? {
            return Err(denied());
        }
        // No replace or cross-volume copy: a duplicate or failed rename
        // leaves the durable retirement marker for a new exact review.
        super::rename_component(&source, &target, false)?;
    }
    Ok(())
}

fn retire_or_restore(root: &Path, op: Operation, value: Retirement) -> io::Result<()> {
    if retirement_review(root, op)? != value {
        return Err(denied());
    }
    let marker = root.join(RETIRED);
    if op == Operation::Uninstall {
        if !exists(&marker)? {
            create(&marker, value.encode().as_bytes())?;
        }
        if service_present()? {
            ServiceHandle::delete_stopped()?;
        }
        if service_present()? {
            return Err(denied());
        }
        move_component(root, super::INSTALLED_CLIENT_EXE, RETIRED_IMAGE, false)?;
        move_component(root, "wintun.dll", RETIRED_DLL, false)?;
        if retirement_review(root, op)? != value || service_present()? {
            return Err(denied());
        }
    } else {
        // Restore the exact previous package, never silently enroll a new
        // lineage or substitute a different image from the portable client.
        move_component(root, super::INSTALLED_CLIENT_EXE, RETIRED_IMAGE, true)?;
        move_component(root, "wintun.dll", RETIRED_DLL, true)?;
        if retirement_review(root, op)? != value {
            return Err(denied());
        }
        if !service_present()? {
            ServiceHandle::restore_registration()?;
        }
        if !service_present()? || retirement_review(root, op)? != value {
            return Err(denied());
        }
        fs::remove_file(marker)?;
        installation::layout_at(root).map_err(|_| denied())?;
    }
    Ok(())
}

pub(super) fn preview(op: Operation, source: [u8; 32]) -> Result<[u8; 32], u32> {
    let _lease = crate::windows_mode::ModeLease::machine().map_err(|_| EXIT_CONFLICT)?;
    let root = installation::root().map_err(|_| EXIT_INSTALL)?;
    let _root = installation::protected(&root, true).map_err(|_| EXIT_INSTALL)?;
    review_pin(&root, op, source).map_err(|_| EXIT_CONFLICT)
}
fn review_pin(root: &Path, op: Operation, source: [u8; 32]) -> io::Result<[u8; 32]> {
    if matches!(op, Operation::Uninstall | Operation::Reinstall) {
        let value = retirement_review(root, op)?;
        let registered = service_present()?;
        let marked = exists(&root.join(RETIRED))?;
        let image_retained = exists(&root.join(RETIRED_IMAGE))?;
        let driver_retained = exists(&root.join(RETIRED_DLL))?;
        Ok(hash(format!("theia-maintenance-v1 {} {} {} {registered} {marked} {image_retained} {driver_retained}", op.name(), value.encode(), hex(source)).as_bytes()))
    } else {
        Ok(reviewed(root, op, source)?.0.confirmation(op))
    }
}
pub(super) fn commit(op: Operation, pin: [u8; 32], source: [u8; 32], image: &[u8]) -> u32 {
    if hash(image) != source {
        return EXIT_CHANGED;
    }
    let Ok(_lease) = crate::windows_mode::ModeLease::machine() else {
        return EXIT_CONFLICT;
    };
    let Ok(root) = installation::root() else {
        return EXIT_INSTALL;
    };
    let Ok(_root) = installation::protected(&root, true) else {
        return EXIT_INSTALL;
    };
    if review_pin(&root, op, source).ok() != Some(pin) {
        return EXIT_CHANGED;
    }
    let result = if matches!(op, Operation::Uninstall | Operation::Reinstall) {
        retirement_review(&root, op).and_then(|value| retire_or_restore(&root, op, value))
    } else {
        reviewed(&root, op, source)
            .and_then(|(review, pending)| update(&root, review, pending, image))
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            crate::diag!(
                Warn,
                "tun_setup",
                "maintenance_failed",
                "os_code" = crate::diagnostics::Value::Count(u64::from(
                    error.raw_os_error().unwrap_or(0) as u32
                ))
            );
            EXIT_INSTALL
        }
    }
}

pub(super) fn dispatch(
    operation: &str,
    confirmation: Option<[u8; 32]>,
    source: [u8; 32],
    image: &[u8],
) -> u32 {
    let Some(operation) = Operation::parse(operation) else {
        return EXIT_CHANGED;
    };
    if let Some(pin) = confirmation {
        return commit(operation, pin, source, image);
    }
    if operation != Operation::Update {
        return match preview(operation, source) {
            Ok(pin) => {
                println!("Confirm maintenance SHA256={}", hex(pin));
                0
            }
            Err(code) => code,
        };
    }
    // Same exact read-only review as the broker; the CLI additionally
    // exposes the state digest for deterministic transaction fixtures.
    let Ok(_lease) = crate::windows_mode::ModeLease::machine() else {
        return EXIT_CONFLICT;
    };
    let Ok(root) = installation::root() else {
        return EXIT_INSTALL;
    };
    let Ok(_root) = installation::protected(&root, true) else {
        return EXIT_INSTALL;
    };
    let Ok((review, pending)) = reviewed(&root, operation, source) else {
        return EXIT_CONFLICT;
    };
    println!("Operation: {}", operation.name());
    println!("Installed image SHA256={}", hex(review.old));
    println!("Reviewed image SHA256={}", hex(review.new));
    println!("Machine state SHA256={}", hex(review.state));
    println!("Interrupted update: {pending}");
    println!(
        "Confirm maintenance SHA256={}",
        hex(review.confirmation(operation))
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_write_recovery_requires_exact_prefix() {
        assert!(incomplete_prefix(b"", b"reviewed"));
        assert!(incomplete_prefix(b"rev", b"reviewed"));
        assert!(!incomplete_prefix(b"reX", b"reviewed"));
        assert!(!incomplete_prefix(b"reviewed", b"reviewed"));
        assert!(!incomplete_prefix(b"reviewed!", b"reviewed"));
    }
    #[test]
    fn retirement_marker_requires_canonical_hashes() {
        let marker = Retirement {
            image: [1; 32],
            state: [2; 32],
        };
        assert_eq!(Retirement::parse(&marker.encode()), Some(marker));
        assert!(Retirement::parse(&(marker.encode() + "\n")).is_none());
        assert!(
            Retirement::parse(&marker.encode().replace("theia-uninstall-v1", "other")).is_none()
        );
        assert!(Retirement::parse(
            &Retirement {
                image: [0; 32],
                ..marker
            }
            .encode()
        )
        .is_none());
    }
    #[test]
    fn maintenance_review_binds_operation_image_and_machine_state() {
        let review = Pending {
            old: [1; 32],
            new: [2; 32],
            state: [3; 32],
        };
        assert_eq!(Pending::parse(&review.encode()), Some(review));
        assert!(Pending::parse(&(review.encode() + "\n")).is_none());
        assert!(Pending::parse(
            &Pending {
                new: review.old,
                ..review
            }
            .encode()
        )
        .is_none());
        let pin = review.confirmation(Operation::Update);
        assert_ne!(pin, review.confirmation(Operation::Uninstall));
        assert!(Operation::parse("unregister").is_none());
        for other in [
            Pending {
                old: [4; 32],
                ..review
            },
            Pending {
                new: [4; 32],
                ..review
            },
            Pending {
                state: [4; 32],
                ..review
            },
        ] {
            assert_ne!(pin, other.confirmation(Operation::Update));
        }
    }
}
