//! What BootWatch records: one entry per thing that starts automatically, and a snapshot
//! of all of them at one moment.

use serde::{Deserialize, Serialize};

pub const SNAPSHOT_SCHEMA: u32 = 1;

/// Where an entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    // Windows
    Run,
    RunOnce,
    StartupFolder,
    Service,
    Driver,
    Task,
    Winlogon,
    BootExecute,
    Ifeo,
    AppInit,
    ActiveSetup,
    Lsa,
    WmiSubscription,
    // Linux
    Systemd,
    Cron,
    Autostart,
    InitScript,
    RcLocal,
    Preload,
    ShellStartup,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Run => "Run key",
            Kind::RunOnce => "RunOnce key",
            Kind::StartupFolder => "Startup folder",
            Kind::Service => "Service",
            Kind::Driver => "Driver",
            Kind::Task => "Scheduled task",
            Kind::Winlogon => "Winlogon",
            Kind::BootExecute => "Boot-time program",
            Kind::Ifeo => "Debugger hijack (IFEO)",
            Kind::AppInit => "AppInit DLL",
            Kind::ActiveSetup => "Active Setup",
            Kind::Lsa => "LSA package",
            Kind::WmiSubscription => "WMI subscription",
            Kind::Systemd => "systemd unit",
            Kind::Cron => "cron job",
            Kind::Autostart => "Desktop autostart",
            Kind::InitScript => "init.d script",
            Kind::RcLocal => "rc.local",
            Kind::Preload => "ld.so.preload",
            Kind::ShellStartup => "Shell startup file",
        }
    }

    /// Whether a snapshot looked for this kind. Snapshots saved before the `sources` field
    /// existed (BootWatch 0.1) looked for every kind except WMI subscriptions.
    pub fn looked_for_in(self, s: &Snapshot) -> bool {
        match &s.sources {
            Some(v) => v.contains(&self),
            None => self != Kind::WmiSubscription,
        }
    }
}

/// A part of a collector, and the kinds of entry it finds: when it records a place it could
/// not read, those kinds are incomplete.
pub type Section<T> = (fn(&mut T), &'static [Kind]);

/// What BootWatch looks for on Windows.
pub const WINDOWS_KINDS: [Kind; 13] = [
    Kind::Run,
    Kind::RunOnce,
    Kind::StartupFolder,
    Kind::Service,
    Kind::Driver,
    Kind::Task,
    Kind::Winlogon,
    Kind::BootExecute,
    Kind::Ifeo,
    Kind::AppInit,
    Kind::ActiveSetup,
    Kind::Lsa,
    Kind::WmiSubscription,
];

/// What BootWatch looks for on Linux.
pub const LINUX_KINDS: [Kind; 7] = [
    Kind::Systemd,
    Kind::Cron,
    Kind::Autostart,
    Kind::InitScript,
    Kind::RcLocal,
    Kind::Preload,
    Kind::ShellStartup,
];

/// Who signed a file (Windows Authenticode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Signature {
    /// A valid signature, in the file itself or in a Windows catalog.
    Signed {
        by: String,
        catalog: bool,
    },
    Unsigned,
    /// A signature that does not verify: the file was changed after signing, or the
    /// certificate is not trusted. The text is Windows' reason.
    Invalid {
        reason: String,
    },
    /// Not checked (Linux, or not an executable file).
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub exists: bool,
    pub size: Option<u64>,
    /// Last modified, RFC 3339.
    pub modified: Option<String>,
    pub sha256: Option<String>,
    pub signature: Signature,
    /// Why the file could not be read, if it could not.
    pub problem: Option<String>,
    /// Windows: the program's own name from its version information (OriginalFilename),
    /// which stays the same across updates of the same program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    /// Linux: the file's permission bits, to notice `chmod +x` and the like.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Linux: the file can be changed by any user.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub world_writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub kind: Kind,
    /// Where it is set: a registry key, a folder, a task path, a file.
    pub location: String,
    /// Its name there.
    pub name: String,
    /// What it runs, exactly as configured.
    pub command: String,
    /// More about it: start type, trigger, account, enabled or not.
    pub detail: Option<String>,
    /// The file the command runs, when it could be found.
    pub file: Option<FileInfo>,
    /// A fingerprint of the entry's whole definition where it lives in files of its own
    /// (systemd units and their drop-ins), so that any change in them is noticed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
}

impl Entry {
    /// The key that identifies this entry between snapshots. GUIDs and long numbers in
    /// names are replaced by placeholders, because Windows renews some tasks under a new
    /// name each time (`ActionCenterTriggerTask-1280...-{guid}`); what they run is still
    /// compared in full, so a renamed entry that runs something else is still reported.
    pub fn id(&self) -> String {
        format!(
            "{:?}|{}|{}",
            self.kind,
            generic(&self.location.to_lowercase()),
            generic(&self.name.to_lowercase())
        )
    }
}

fn is_guid(b: &[u8]) -> bool {
    b.len() >= 36
        && b[..36].iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// `x-{8f0e...}-128000000001627409` -> `x-{guid}-#`.
pub fn generic(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if is_guid(&b[i..]) {
            out.push_str("guid");
            i += 36;
        } else if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i - start >= 9 {
                out.push('#');
            } else {
                out.push_str(&s[start..i]);
            }
        } else {
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub tool: String,
    pub version: String,
    /// "windows" or "linux".
    pub os: String,
    /// What was looked at: "this computer", or the folder given with --root.
    pub scope: String,
    pub collected_at: String,
    /// Whether it ran with administrator (root) rights: some places need them.
    pub elevated: bool,
    pub entries: Vec<Entry>,
    /// Places that could not be read, and why. They are not in `entries`.
    pub gaps: Vec<String>,
    /// The kinds of entry looked for. Missing in snapshots from BootWatch 0.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<Kind>>,
    /// Kinds of entry with at least one place that could not be read (see `gaps`): an entry
    /// of such a kind that is not seen may still be there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<Kind>,
}

impl Snapshot {
    pub fn from_json(text: &str) -> Result<Snapshot, String> {
        let s: Snapshot = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("not a BootWatch snapshot: {e}"))?;
        if s.schema != SNAPSHOT_SCHEMA {
            return Err(format!(
                "snapshot schema {} is not supported (this BootWatch reads {SNAPSHOT_SCHEMA})",
                s.schema
            ));
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_parts_of_names() {
        assert_eq!(
            generic(
                "actioncentertriggertask-128000000001627409-render-{60668aa9-358a-4782-b081-275ad9fb8c8f}"
            ),
            "actioncentertriggertask-#-render-{guid}"
        );
        // short numbers, versions and non-ASCII text are kept
        assert_eq!(generic("app 2.1.3 v12345678"), "app 2.1.3 v12345678");
        assert_eq!(
            generic("Größe-{ABCDEF00-1111-2222-3333-444455556666}"),
            "Größe-{guid}"
        );
        assert_eq!(generic("{abc}"), "{abc}");
    }

    #[test]
    fn snapshots_from_0_1_still_load() {
        let old = r#"{"schema":1,"tool":"bootwatch","version":"0.1.0","os":"windows",
            "scope":"this computer","collected_at":"2026-12-12T00:00:00Z","elevated":false,
            "entries":[],"gaps":[]}"#;
        let s = Snapshot::from_json(old).unwrap();
        assert_eq!(s.sources, None);
        assert!(s.incomplete.is_empty());
        assert!(Kind::Run.looked_for_in(&s));
        assert!(!Kind::WmiSubscription.looked_for_in(&s));
        // and a new snapshot keeps both fields
        let mut s2 = s.clone();
        s2.sources = Some(WINDOWS_KINDS.to_vec());
        s2.incomplete = vec![Kind::WmiSubscription];
        let back = Snapshot::from_json(&serde_json::to_string(&s2).unwrap()).unwrap();
        assert_eq!(back, s2);
        assert!(Kind::WmiSubscription.looked_for_in(&back));
    }
}
