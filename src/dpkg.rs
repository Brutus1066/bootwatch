//! Which files came from an installed package on Debian, Ubuntu and their relatives, read
//! from dpkg's own database (`/var/lib/dpkg`) without running it. It tells a package update
//! from a file someone replaced. Someone with root rights could change that database too, so
//! a match is a reason for less noise, not a proof.

use crate::unix::resolve;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// What the database says about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owned {
    pub package: String,
    pub md5: String,
    pub config: bool,
}

const INFO: &str = "var/lib/dpkg/info";

/// Whether this system has a dpkg database.
pub fn present(root: &Path) -> bool {
    root.join(INFO).is_dir()
}

fn is_md5(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Looks up files (paths relative to `root`, links already followed). A file that no
/// package owns, or that dpkg was told to divert, is not in the answer.
pub fn owners(root: &Path, wanted: &HashSet<String>) -> HashMap<String, Owned> {
    let mut out = HashMap::new();
    let Ok(rd) = std::fs::read_dir(root.join(INFO)) else {
        return out;
    };
    // On merged systems packages still say `lib/x` or `bin/x` for `usr/lib/x`.
    let mut merged: HashMap<String, String> = HashMap::new();
    let mut real = |path: &str| -> String {
        match path.split_once('/') {
            Some((top, rest)) if top == "bin" || top == "sbin" || top.starts_with("lib") => {
                let to = merged
                    .entry(top.to_string())
                    .or_insert_with(|| resolve(root, top));
                format!("{to}/{rest}")
            }
            _ => path.to_string(),
        }
    };
    let mut lists: Vec<_> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "md5sums"))
        .collect();
    lists.sort();
    for list in lists {
        let Ok(text) = std::fs::read_to_string(&list) else {
            continue;
        };
        let name = list
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        // libc6:amd64 -> libc6
        let name = name.split(':').next().unwrap_or("").to_string();
        for line in text.lines() {
            let Some((md5, path)) = line.split_once("  ") else {
                continue;
            };
            let path = real(path);
            if is_md5(md5) && wanted.contains(&path) {
                out.insert(
                    path,
                    Owned {
                        package: name.clone(),
                        md5: md5.to_ascii_lowercase(),
                        config: false,
                    },
                );
            }
        }
    }
    // Settings files are listed in the status file: `Conffiles:`, then ` /etc/x md5`.
    if let Ok(status) = std::fs::read_to_string(root.join("var/lib/dpkg/status")) {
        let mut package = "";
        let mut in_list = false;
        for line in status.lines() {
            if let Some(p) = line.strip_prefix("Package: ") {
                package = p.trim();
                in_list = false;
            } else if line.starts_with("Conffiles:") {
                in_list = true;
            } else if !line.starts_with(' ') {
                in_list = false;
            } else if in_list {
                let mut words = line.split_whitespace();
                let (Some(path), Some(md5)) = (words.next(), words.next()) else {
                    continue;
                };
                let path = path.trim_start_matches('/');
                // `obsolete` and `remove-on-upgrade` files are no longer the package's.
                if is_md5(md5) && words.next().is_none() && wanted.contains(path) {
                    out.insert(
                        path.to_string(),
                        Owned {
                            package: package.to_string(),
                            md5: md5.to_ascii_lowercase(),
                            config: true,
                        },
                    );
                }
            }
        }
    }
    // Diverted files: another package's file lives at that path. Three lines each.
    if let Ok(text) = std::fs::read_to_string(root.join("var/lib/dpkg/diversions")) {
        for from in text.lines().step_by(3) {
            out.remove(&real(from.trim_start_matches('/')));
        }
    }
    out
}

pub fn md5_of(path: &Path) -> Option<String> {
    use md5::{Digest, Md5};
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Md5::new();
    std::io::copy(&mut f, &mut h).ok()?;
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners_from_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(!present(root));
        let info = root.join(INFO);
        std::fs::create_dir_all(&info).unwrap();
        let sum = "900150983cd24fb0d6963f7d28e17f72"; // md5 of "abc"
        std::fs::write(
            // A colon is not possible in a file name on Windows.
            info.join(if cfg!(windows) {
                "tool.md5sums"
            } else {
                "tool:amd64.md5sums"
            }),
            format!("{sum}  usr/bin/tool\n{sum}  usr/bin/diverted\nnot a line\nbad  usr/bin/bad\n"),
        )
        .unwrap();
        std::fs::write(
            root.join("var/lib/dpkg/status"),
            format!(
                "Package: conf\nConffiles:\n /etc/a.conf {sum}\n /etc/old.conf {sum} obsolete\nDescription: x\n /etc/no.conf {sum}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("var/lib/dpkg/diversions"),
            "/usr/bin/diverted\n/usr/bin/diverted.real\nother\n",
        )
        .unwrap();
        let wanted: HashSet<String> = [
            "usr/bin/tool",
            "usr/bin/diverted",
            "usr/bin/bad",
            "usr/bin/mine",
            "etc/a.conf",
            "etc/old.conf",
            "etc/no.conf",
        ]
        .map(String::from)
        .into();
        let got = owners(root, &wanted);
        let mut names: Vec<&str> = got.keys().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["etc/a.conf", "usr/bin/tool"]);
        assert_eq!(got["usr/bin/tool"].package, "tool");
        assert!(got["etc/a.conf"].config && got["etc/a.conf"].package == "conf");
        let p = root.join("abc");
        std::fs::write(&p, "abc").unwrap();
        assert_eq!(md5_of(&p).as_deref(), Some(sum));
    }
}
