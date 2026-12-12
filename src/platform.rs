//! Collects a snapshot of this computer, or of a Linux system's files under a folder.

use crate::fileinfo::Cache;
use crate::model::{Kind, LINUX_KINDS, SNAPSHOT_SCHEMA, Signature, Snapshot};
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub fn signature(path: &Path) -> Signature {
    crate::win::signature(path)
}

#[cfg(not(windows))]
pub fn signature(_: &Path) -> Signature {
    Signature::NotChecked
}

#[cfg(windows)]
pub fn original_name(path: &Path) -> Option<String> {
    crate::win::original_name(path)
}

#[cfg(not(windows))]
pub fn original_name(_: &Path) -> Option<String> {
    None
}

/// What to look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    ThisComputer,
    /// A Linux system's files: a mounted disk, a container's root folder, a backup.
    Root(PathBuf),
}

impl Scope {
    pub fn describe(&self) -> String {
        match self {
            Scope::ThisComputer => "this computer".into(),
            Scope::Root(p) => format!("Linux files under {}", p.display()),
        }
    }
}

fn now() -> String {
    jiff::Timestamp::now()
        .round(jiff::Unit::Second)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

fn finish(
    os: &str,
    scope: &Scope,
    elevated: bool,
    mut entries: Vec<crate::model::Entry>,
    gaps: Vec<String>,
    sources: &[Kind],
    mut incomplete: Vec<Kind>,
) -> Snapshot {
    incomplete.sort();
    incomplete.dedup();
    entries.sort_by(|a, b| {
        (a.kind, a.location.to_lowercase(), a.name.to_lowercase()).cmp(&(
            b.kind,
            b.location.to_lowercase(),
            b.name.to_lowercase(),
        ))
    });
    Snapshot {
        schema: SNAPSHOT_SCHEMA,
        tool: "bootwatch".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: os.into(),
        scope: scope.describe(),
        collected_at: now(),
        elevated,
        entries,
        gaps,
        sources: Some(sources.to_vec()),
        incomplete,
    }
}

/// Takes a snapshot. `progress(done, total)` is called while files are looked at.
pub fn snapshot(
    scope: &Scope,
    cache: &mut Cache,
    progress: &(dyn Fn(usize, usize) + Sync),
) -> Result<Snapshot, String> {
    match scope {
        Scope::Root(root) => {
            if !root.is_dir() {
                return Err(format!("{} is not a folder", root.display()));
            }
            if !root.join("etc").is_dir() {
                return Err(format!(
                    "{} does not look like a Linux system: it has no etc folder",
                    root.display()
                ));
            }
            let (entries, gaps, incomplete) = crate::unix::collect(root, cache);
            Ok(finish(
                "linux",
                scope,
                false,
                entries,
                gaps,
                &LINUX_KINDS,
                incomplete,
            ))
        }
        Scope::ThisComputer => this_computer(scope, cache, progress),
    }
}

#[cfg(windows)]
fn this_computer(
    scope: &Scope,
    cache: &mut Cache,
    progress: &(dyn Fn(usize, usize) + Sync),
) -> Result<Snapshot, String> {
    let (found, gaps, incomplete) = crate::win::collect();
    let paths: Vec<String> = found.iter().filter_map(|(_, t)| t.clone()).collect();
    let files = cache.inspect_many(&paths, true, progress);
    let entries = found
        .into_iter()
        .map(|(mut e, t)| {
            e.file = t.and_then(|t| files.get(&t.to_lowercase()).cloned());
            e
        })
        .collect();
    Ok(finish(
        "windows",
        scope,
        crate::win::is_elevated(),
        entries,
        gaps,
        &crate::model::WINDOWS_KINDS,
        incomplete,
    ))
}

#[cfg(target_os = "linux")]
fn this_computer(
    scope: &Scope,
    cache: &mut Cache,
    _: &(dyn Fn(usize, usize) + Sync),
) -> Result<Snapshot, String> {
    let (entries, gaps, incomplete) = crate::unix::collect(Path::new("/"), cache);
    Ok(finish(
        "linux",
        scope,
        crate::unix::is_root(),
        entries,
        gaps,
        &LINUX_KINDS,
        incomplete,
    ))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn this_computer(
    _: &Scope,
    _: &mut Cache,
    _: &(dyn Fn(usize, usize) + Sync),
) -> Result<Snapshot, String> {
    Err(
        "this system is not supported yet: BootWatch reads Windows and Linux. \
         Use --root to check a Linux system's files from here."
            .into(),
    )
}
