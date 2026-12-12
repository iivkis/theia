//! Cleanup only stages created by the native installer transaction, after
//! both recorded processes have exited. Unknown objects and repair backups
//! are retained. The caller holds the exclusive machine mode lease.
use super::{denied, installation, Process};
use std::{fs, io::{self, Read}, os::windows::io::AsRawHandle, path::{Path, PathBuf}};
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
    Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
    System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION},
};

pub(super) const MARKER: &str = installation::SETUP_STAGE_OWNER;
const PREFIX: &str = "theia-setup-stage-v1";
const MAX_STAGES: usize = 64;

#[derive(Debug, PartialEq, Eq)]
struct Owner<'a> {
    id: &'a str,
    helper: u32,
    child: u32,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn owner(text: &str) -> Option<Owner<'_>> {
    let mut fields = text.split(' ');
    if fields.next()? != PREFIX { return None; }
    let id = fields.next()?;
    let helper = fields.next()?.parse::<u32>().ok()?;
    let child = fields.next()?.parse::<u32>().ok()?;
    if fields.next().is_some() || !lower_hex(id, 32) || helper == 0 || child == 0 || helper == child
        || text != format!("{PREFIX} {id} {helper} {child}")
    {
        return None;
    }
    Some(Owner { id, helper, child })
}

fn gone(pid: u32) -> bool {
    // Access denied or a reused live PID is not evidence of death.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x00100000, 0, pid) };
    if handle.is_null() {
        return io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32);
    }
    let process = Process(handle);
    unsafe { WaitForSingleObject(process.0, 0) == WAIT_OBJECT_0 }
}

fn protected_file(path: &Path) -> io::Result<fs::File> {
    let file = installation::protected(path, false)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.nNumberOfLinks != 1
    {
        return Err(denied());
    }
    Ok(file)
}

fn marker_text(path: &Path) -> io::Result<String> {
    let file = protected_file(path)?;
    let mut text = String::new();
    file.take(129).read_to_string(&mut text)?;
    if text.len() > 128 { return Err(denied()); }
    Ok(text)
}

fn verify_owner(text: &str, expected_id: Option<&str>) -> io::Result<()> {
    let owner = owner(text).ok_or_else(denied)?;
    if expected_id.is_some_and(|id| id != owner.id)
        || !gone(owner.helper) || !gone(owner.child)
    {
        return Err(denied());
    }
    Ok(())
}

pub(super) fn clear_published_marker(root: &Path) -> io::Result<()> {
    let path = root.join(MARKER);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let _directory = installation::protected(root, true)?;
    // The pending root was admitted under the machine lease. Retire only
    // its prior transaction marker; the installer must independently
    // validate any partial SCM service and every original component.
    verify_owner(&marker_text(&path)?, None)?;
    fs::remove_file(path)
}

pub(super) fn verify_swap_marker(root: &Path, stage: &Path, id: &str) -> io::Result<()> {
    let text = marker_text(&root.join(MARKER))?;
    let owner = owner(&text).ok_or_else(denied)?;
    if owner.helper != std::process::id() || owner.id != id
        || marker_text(&stage.join(MARKER))? != text
    {
        return Err(denied());
    }
    Ok(())
}

pub(super) fn finalize_owner_marker(root: &Path, child: u32) -> io::Result<()> {
    let path = root.join(MARKER);
    let _directory = installation::protected(root, true)?;
    let text = marker_text(&path)?;
    let owner = owner(&text).ok_or_else(denied)?;
    if owner.helper != std::process::id() || owner.child != child {
        return Err(denied());
    }
    // The caller has already confirmed that its private job is empty.
    fs::remove_file(path)
}

fn geo_name(name: &str) -> bool {
    ["-geosite.dat", "-geoip-lite.dat"].into_iter().any(|suffix| {
        name.strip_suffix(suffix).is_some_and(|hash| lower_hex(hash, 64))
    })
}

fn cleanup_stage(path: &Path, id: &str) -> io::Result<()> {
    let directory = installation::protected(path, true)?;
    let marker = path.join(MARKER);
    verify_owner(&marker_text(&marker)?, Some(id))?;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut pins = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(denied)?;
        let leaf = entry.path();
        match name {
            MARKER => {}
            "theia-client.exe" | "anti-dpi.toml" | "wintun.zip" | "wintun.dll"
            | "LICENSE-Wintun.txt" | "install.toml" | "setup-pending" => {
                pins.push(protected_file(&leaf)?);
                files.push(leaf);
            }
            "ledger" => {
                pins.push(installation::protected(&leaf, true)?);
                if fs::read_dir(&leaf)?.next().is_some() { return Err(denied()); }
                dirs.push(leaf);
            }
            "geodata" => {
                pins.push(installation::protected(&leaf, true)?);
                let mut count = 0;
                for geo in fs::read_dir(&leaf)? {
                    let geo = geo?;
                    count += 1;
                    if count > 2 || !geo.file_name().to_str().is_some_and(geo_name) { return Err(denied()); }
                    pins.push(protected_file(&geo.path())?);
                    files.push(geo.path());
                }
                dirs.push(leaf);
            }
            // In particular, never discard previous-theia-client.exe.
            _ => return Err(denied()),
        }
    }
    // Complete inventory checked before mutation. The protected parent and
    // machine lease exclude ordinary-user and cooperating installer writers.
    drop(pins);
    drop(directory);
    for file in files { fs::remove_file(file)?; }
    for dir in dirs { fs::remove_dir(dir)?; }
    fs::remove_file(marker)?;
    fs::remove_dir(path)
}

pub(super) fn cleanup_orphans(root: &Path) {
    let (Some(parent), Some(name)) = (root.parent(), root.file_name().and_then(|n| n.to_str())) else { return; };
    let prefix = format!("{name}.setup-");
    let Ok(entries) = fs::read_dir(parent) else { return; };
    let mut scanned = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_prefix(&prefix)) else { continue; };
        if !lower_hex(id, 32) { continue; }
        scanned += 1;
        if scanned > MAX_STAGES { break; }
        if cleanup_stage(&entry.path(), id).is_ok() {
            crate::diag!(Info, "tun_setup", "orphan_stage_removed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_identity_requires_exact_current_version_and_distinct_pids() {
        let id = "a".repeat(32);
        let valid = format!("{PREFIX} {id} 12 34");
        assert_eq!(owner(&valid), Some(Owner { id: &id, helper: 12, child: 34 }));
        for invalid in [
            format!("{valid}\n"), format!("{PREFIX} {id} 0 34"),
            format!("{PREFIX} {id} 12 12"), format!("{PREFIX} {id} 012 34"),
            format!("{PREFIX} {} 12 34", id.to_uppercase()),
            format!("other {id} 12 34"), format!("{valid} extra"),
        ] { assert!(owner(&invalid).is_none()); }
        assert!(geo_name(&format!("{}-geosite.dat", "b".repeat(64))));
        assert!(!geo_name("unrelated.dat"));
        assert!(!gone(std::process::id()));
    }
}
