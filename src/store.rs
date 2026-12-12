//! Where snapshots are kept: the baseline (the state you accepted) and the last snapshot
//! (used only to skip hashing files that have not changed).

use crate::model::Snapshot;
use crate::platform::Scope;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// BOOTWATCH_DATA, else %LOCALAPPDATA%\bootwatch, else $XDG_STATE_HOME/bootwatch or
/// ~/.local/state/bootwatch.
pub fn default_dir() -> Result<PathBuf, String> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(d) = env("BOOTWATCH_DATA") {
        return Ok(d);
    }
    if cfg!(windows) {
        if let Some(d) = env("LOCALAPPDATA") {
            return Ok(d.join("bootwatch"));
        }
    } else {
        if let Some(d) = env("XDG_STATE_HOME") {
            return Ok(d.join("bootwatch"));
        }
        if let Some(h) = env("HOME") {
            return Ok(h.join(".local").join("state").join("bootwatch"));
        }
    }
    Err("cannot tell where to keep the baseline: set BOOTWATCH_DATA or use --data-dir".into())
}

/// The file name for a scope: one baseline for this computer, one per --root folder.
fn stem(scope: &Scope) -> String {
    match scope {
        Scope::ThisComputer => "this-computer".into(),
        Scope::Root(p) => {
            let abs = std::path::absolute(p).unwrap_or_else(|_| p.clone());
            let h = Sha256::digest(abs.to_string_lossy().as_bytes());
            format!(
                "root-{}",
                h.iter()
                    .take(6)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        }
    }
}

pub struct Store {
    pub dir: PathBuf,
    pub scope: Scope,
}

impl Store {
    pub fn baseline_path(&self) -> PathBuf {
        self.dir
            .join(format!("baseline-{}.json", stem(&self.scope)))
    }
    /// Made when the usual baseline is first saved, so that a baseline deleted later is
    /// noticed instead of silently replaced.
    pub fn marker_path(&self) -> PathBuf {
        self.dir
            .join(format!("baseline-{}.made", stem(&self.scope)))
    }
    pub fn mark(&self) {
        let _ = std::fs::write(self.marker_path(), "BootWatch saved a baseline here.\n");
    }
    pub fn last_path(&self) -> PathBuf {
        self.dir.join(format!("last-{}.json", stem(&self.scope)))
    }
    pub fn baseline(&self) -> Result<Option<Snapshot>, String> {
        read_optional(&self.baseline_path())
    }
    /// The last snapshot, if it can be read; a damaged one is ignored, it is only a cache.
    pub fn last(&self) -> Option<Snapshot> {
        read_optional(&self.last_path()).ok().flatten()
    }
    pub fn save_baseline(&self, s: &Snapshot) -> Result<(), String> {
        write_atomic(&self.baseline_path(), s)
    }
    pub fn save_last(&self, s: &Snapshot) -> Result<(), String> {
        write_atomic(&self.last_path(), s)
    }
}

pub fn read(path: &Path) -> Result<Snapshot, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    Snapshot::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn read_optional(path: &Path) -> Result<Option<Snapshot>, String> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => read(path).map(Some),
    }
}

/// Writes a new file next to the target and renames it over, so a crash never leaves half a
/// file. The temporary name is unique and created fresh, so it cannot follow a planted link.
pub fn write_atomic(path: &Path, s: &Snapshot) -> Result<(), String> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())? + "\n";
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "snapshot".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{name}.{}.{nanos}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
    let written = f.write_all(text.as_bytes()).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("could not write {}: {e}", tmp.display()));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not write {}: {e}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            dir: dir.path().join("deep").join("er"),
            scope: Scope::ThisComputer,
        };
        assert!(store.baseline().unwrap().is_none());
        let s = Snapshot {
            schema: 1,
            tool: "bootwatch".into(),
            version: "0".into(),
            os: "linux".into(),
            scope: "x".into(),
            collected_at: "2026-01-01T00:00:00Z".into(),
            elevated: false,
            entries: vec![],
            gaps: vec!["g".into()],
            sources: None,
            incomplete: Vec::new(),
        };
        store.save_baseline(&s).unwrap();
        assert_eq!(store.baseline().unwrap().unwrap(), s);
        // a damaged baseline is an error, a damaged cache is ignored
        std::fs::write(store.baseline_path(), "{").unwrap();
        std::fs::write(store.last_path(), "{").unwrap();
        assert!(store.baseline().is_err());
        assert!(store.last().is_none());
    }

    #[test]
    fn each_root_has_its_own_baseline() {
        let a = Store {
            dir: "d".into(),
            scope: Scope::Root("/mnt/a".into()),
        };
        let b = Store {
            dir: "d".into(),
            scope: Scope::Root("/mnt/b".into()),
        };
        assert_ne!(a.baseline_path(), b.baseline_path());
    }
}
