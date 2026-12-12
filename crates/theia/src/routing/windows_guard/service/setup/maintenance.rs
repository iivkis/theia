//! Explicit local binary maintenance, separate from first-install Repair.
//! The fixed service and protected machine data are never reset. The caller
//! runs the exact reviewed client image; no downloader or arbitrary path.
use super::{atomic_image_rename, denied, digest, hash, hex, installation, protected_image_hash, staging, verify_installed_layout, MAX_CONFIG, MAX_IMAGE, EXIT_CHANGED, EXIT_CONFLICT, EXIT_INSTALL};
use installation::{ServiceHandle, UPDATE_PENDING, UPDATE_NEW, UPDATE_BACKUP};
use std::{fs, io::{self, Read, Write}, path::Path};
use windows_sys::Win32::System::Services::SERVICE_STOPPED;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation { Update, Unregister }
impl Operation {
    fn parse(value: &str) -> Option<Self> {
        match value { "update" => Some(Self::Update), "unregister" => Some(Self::Unregister), _ => None }
    }
    fn name(self) -> &'static str {
        match self { Self::Update => "update", Self::Unregister => "unregister" }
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
        format!("theia-update-v1 {} {} {}", hex(self.old), hex(self.new), hex(self.state))
    }
    fn parse(text: &str) -> Option<Self> {
        let mut fields = text.split(' ');
        if fields.next()? != "theia-update-v1" { return None; }
        let value = Self { old: digest(fields.next()?)?, new: digest(fields.next()?)?, state: digest(fields.next()?)? };
        (value.old != value.new && value.encode() == text).then_some(value)
    }
    fn confirmation(self, operation: Operation) -> [u8; 32] {
        hash(format!("theia-maintenance-v1 {} {}", operation.name(), self.encode()).as_bytes())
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
    if len > limit { return Err(denied()); }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len { return Err(denied()); }
    Ok(bytes)
}
fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = super::super::machine_file(path, false)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if read(path, bytes.len() as u64)? != bytes { return Err(denied()); }
    Ok(())
}
fn ensure_file(path: &Path, bytes: &[u8], expected: [u8; 32]) -> io::Result<()> {
    if hash(bytes) != expected { return Err(denied()); }
    if !exists(path)? { create(path, bytes)?; }
    if protected_image_hash(path)? != expected { return Err(denied()); }
    Ok(())
}

fn stopped() -> io::Result<()> {
    if crate::windows_mode::recovery_pending()? { return Err(denied()); }
    let status = ServiceHandle::open_for_status()?.status()?;
    if status.dwCurrentState != SERVICE_STOPPED || status.dwProcessId != 0 { return Err(denied()); }
    Ok(())
}

// Bind the exact saved machine state without opening a writer, resetting
// enrollment, touching lock files, or interpreting unrelated root objects.
fn state_digest(root: &Path) -> io::Result<[u8; 32]> {
    let mut entries = Vec::new();
    for (name, limit) in [("anti-dpi.toml", MAX_CONFIG), ("install.toml", 4096), ("wintun.dll", 16 * 1024 * 1024)] {
        entries.push((name.to_owned(), hash(&read(&root.join(name), limit)?)));
    }
    let ledger = root.join("ledger");
    let _ledger = installation::protected(&ledger, true)?;
    for item in fs::read_dir(&ledger)? {
        let item = item?;
        let name = item.file_name().into_string().map_err(|_| denied())?;
        if entries.len() >= 32 { return Err(denied()); }
        entries.push((format!("ledger/{name}"), hash(&read(&item.path(), MAX_CONFIG)?)));
    }
    for item in fs::read_dir(root)? {
        let item = item?;
        let name = item.file_name().into_string().map_err(|_| denied())?;
        if name.starts_with(".anti-dpi-floor-") && name.ends_with(".tun.toml") {
            if entries.len() >= 32 { return Err(denied()); }
            entries.push((name, hash(&read(&item.path(), MAX_CONFIG)?)));
        }
    }
    entries.sort_unstable_by(|a,b| a.0.cmp(&b.0));
    let mut bytes = Vec::new();
    for (name,digest) in entries {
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
    let floor_absent = crate::anti_dpi::authority::tun_floor_absent(policy).map_err(|_| denied())?;
    match (empty, floor_absent) {
        (true, true) => Ok(()), // installed, not yet enrolled
        (false, false) => {
            let raw = read(&root.join("install.toml"), 4096)?;
            let (_, lineage) = installation::parse_manifest(std::str::from_utf8(&raw).map_err(|_| denied())?)?;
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
    if pending && operation != Operation::Update { return Err(denied()); }
    let (installed, policy) = verify_installed_layout(None, pending)?;
    compatible_state(root, &policy)?;
    let old = protected_image_hash(&installed)?;
    let state = state_digest(root)?;
    let review = if pending {
        let bytes = read(&marker, 256)?;
        let value = Pending::parse(std::str::from_utf8(&bytes).map_err(|_| denied())?).ok_or_else(denied)?;
        if value.new != source || value.state != state || (old != value.old && old != value.new) { return Err(denied()); }
        value
    } else {
        if operation == Operation::Update && old == source { return Err(denied()); }
        Pending { old, new: source, state }
    };
    stopped()?;
    Ok((review, pending))
}

fn update(root: &Path, review: Pending, pending: bool, image: &[u8]) -> io::Result<()> {
    let marker = root.join(UPDATE_PENDING);
    let source = root.join(UPDATE_NEW);
    let backup = root.join(UPDATE_BACKUP);
    let installed = root.join(super::INSTALLED_CLIENT_EXE);
    if !pending { create(&marker, review.encode().as_bytes())?; }
    let current = protected_image_hash(&installed)?;
    if current == review.old {
        let original = read(&installed, MAX_IMAGE)?;
        ensure_file(&backup, &original, review.old)?;
        ensure_file(&source, image, review.new)?;
        stopped()?;
        if state_digest(root)? != review.state || protected_image_hash(&installed)? != review.old { return Err(denied()); }
        atomic_image_rename(&source, &installed)?;
    } else if current != review.new {
        return Err(denied());
    }
    // A resumed transaction can complete only the same reviewed replacement.
    // Any mismatched leftover, including an incomplete write, remains intact.
    if exists(&source)? && protected_image_hash(&source)? != review.new { return Err(denied()); }
    if exists(&backup)? && protected_image_hash(&backup)? != review.old { return Err(denied()); }
    let (_, policy) = verify_installed_layout(Some(review.new), true)?;
    compatible_state(root, &policy)?;
    stopped()?;
    if state_digest(root)? != review.state { return Err(denied()); }
    if exists(&source)? { fs::remove_file(&source)?; }
    if exists(&backup)? { fs::remove_file(&backup)?; }
    if read(&marker, 256)? != review.encode().as_bytes() { return Err(denied()); }
    fs::remove_file(marker)?;
    installation::layout_at(root).map_err(|_| denied())?;
    Ok(())
}

pub(super) fn dispatch(operation: &str, confirmation: Option<[u8; 32]>, source: [u8; 32], image: &[u8]) -> u32 {
    let Some(operation) = Operation::parse(operation) else { return EXIT_CHANGED; };
    let Ok(_lease) = crate::windows_mode::ModeLease::machine() else { return EXIT_CONFLICT; };
    let Ok(root) = installation::root() else { return EXIT_INSTALL; };
    let Ok(_root) = installation::protected(&root, true) else { return EXIT_INSTALL; };
    let Ok((review, pending)) = reviewed(&root, operation, source) else { return EXIT_CONFLICT; };
    let expected = review.confirmation(operation);
    let Some(confirmation) = confirmation else {
        println!("Operation: {}", operation.name());
        println!("Installed image SHA256={}", hex(review.old));
        println!("Reviewed image SHA256={}", hex(review.new));
        println!("Machine state SHA256={}", hex(review.state));
        println!("Interrupted update: {pending}");
        println!("Confirm maintenance SHA256={}", hex(expected));
        return 0;
    };
    if confirmation != expected { return EXIT_CHANGED; }
    let result = match operation {
        Operation::Update => update(&root, review, pending, image),
        Operation::Unregister => (|| {
            stopped()?;
            if state_digest(&root)? != review.state || protected_image_hash(&root.join(super::INSTALLED_CLIENT_EXE))? != review.old { return Err(denied()); }
            ServiceHandle::delete_stopped()
        })(),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            crate::diag!(Warn, "tun_setup", "maintenance_failed", "os_code" = crate::diagnostics::Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32)));
            EXIT_INSTALL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_review_binds_operation_image_and_machine_state() {
        let review = Pending { old: [1;32], new: [2;32], state: [3;32] };
        assert_eq!(Pending::parse(&review.encode()), Some(review));
        assert!(Pending::parse(&(review.encode() + "\n")).is_none());
        assert!(Pending::parse(&Pending { new: review.old, ..review }.encode()).is_none());
        let pin = review.confirmation(Operation::Update);
        assert_ne!(pin, review.confirmation(Operation::Unregister));
        for other in [Pending { old: [4;32], ..review }, Pending { new: [4;32], ..review }, Pending { state: [4;32], ..review }] {
            assert_ne!(pin, other.confirmation(Operation::Update));
        }
    }
}
