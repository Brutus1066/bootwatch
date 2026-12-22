//! The less common places Windows starts something from. Each function reads one of them.

use super::*;
use windows_sys::Win32::System::Registry::HKEY_USERS;

const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const STARTUP: &str = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";

/// What starts a service that is set to manual, from its TriggerInfo keys. Triggers can also
/// stop a service: those do not count.
pub(super) fn start_triggers(service: &Key) -> Vec<&'static str> {
    let Some(info) = service.sub("TriggerInfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for n in info.subkeys() {
        let Some(t) = info.sub(&n) else { continue };
        if t.dword("Action") != Some(1) {
            continue;
        }
        let what = match t.dword("Type") {
            Some(1) => "when a device is connected",
            Some(2) => "when the network comes up or goes down",
            Some(3) => "when the computer joins or leaves a domain",
            Some(4) => "when a firewall port opens or closes",
            Some(5) => "when group policy changes",
            Some(6) => "on a network request",
            Some(7) => "on a system state change",
            Some(20) => "on a Windows event",
            _ => "on another trigger",
        };
        if !out.contains(&what) {
            out.push(what);
        }
    }
    out
}

/// Whether one of a service's failure actions is "run a program". The value is a
/// SERVICE_FAILURE_ACTIONS as 32-bit Windows laid it out: the number of actions at byte 12,
/// then from byte 20 pairs of (type, delay); type 3 is "run a program".
pub(super) fn runs_on_failure(actions: &[u8]) -> bool {
    let word = |at: usize| {
        actions
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let n = word(12).unwrap_or(0).min(64) as usize;
    (0..n).any(|i| word(20 + i * 8) == Some(3))
}

/// The default handler of the program types: the file itself.
fn default_handler(command: &str) -> bool {
    let c = command.trim();
    c == "\"%1\" %*" || c.eq_ignore_ascii_case("\"%1\" /S")
}

/// A path from another account's registry, with that account's folders filled in.
pub(super) fn expand_for(profile: &str, s: &str) -> String {
    let mut out = s.to_string();
    for (name, rel) in [
        ("%USERPROFILE%", ""),
        ("%APPDATA%", r"\AppData\Roaming"),
        ("%LOCALAPPDATA%", r"\AppData\Local"),
        ("%TEMP%", r"\AppData\Local\Temp"),
        ("%TMP%", r"\AppData\Local\Temp"),
    ] {
        while let Some(at) = out.to_ascii_uppercase().find(name) {
            out.replace_range(at..at + name.len(), &format!("{profile}{rel}"));
        }
    }
    out
}

impl Collector {
    /// Each `Script` and `Parameters` pair of a group policy scripts key.
    fn policy_scripts(&mut self, hive: Hive, which: &str, when: &str) {
        let base =
            format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\{which}");
        let Some(k) = self.open(hive, &base) else {
            return;
        };
        for policy in k.subkeys() {
            let Some(p) = k.sub(&policy) else { continue };
            let folder = p.text("FileSysPath").unwrap_or_default();
            for n in p.subkeys() {
                let Some(s) = p.sub(&n) else { continue };
                let Some(script) = s.text("Script").filter(|x| !x.trim().is_empty()) else {
                    continue;
                };
                let args = s.text("Parameters").unwrap_or_default();
                // A bare name is in the policy's own folder.
                let path = if script.contains(":\\") || script.starts_with(r"\\") {
                    script.clone()
                } else {
                    format!(r"{folder}\Scripts\{which}\{script}")
                };
                let target = Some(expand(path.trim().trim_matches('"')));
                self.push_with(
                    Kind::LogonScript,
                    format!(r"{}\{base}", hive.name()),
                    format!("{which} script {policy}.{n}"),
                    format!("{script} {args}").trim().to_string(),
                    Some(format!("group policy; {when}")),
                    target,
                );
            }
        }
    }

    pub(super) fn logon_scripts(&mut self) {
        if let Some(k) = self.open(Hive::Cu, "Environment")
            && let Some(cmd) = k
                .text("UserInitMprLogonScript")
                .filter(|c| !c.trim().is_empty())
        {
            self.push(
                Kind::LogonScript,
                r"HKCU\Environment".into(),
                "UserInitMprLogonScript".into(),
                cmd,
                Some("runs at sign-in".into()),
            );
        }
        self.policy_scripts(Hive::Lm, "Startup", "runs at startup");
        self.policy_scripts(Hive::Lm, "Shutdown", "runs at shutdown");
        self.policy_scripts(Hive::Cu, "Logon", "runs at sign-in");
        self.policy_scripts(Hive::Cu, "Logoff", "runs at sign-out");
    }

    /// The startup keys and folders of the other accounts. The registry of an account that
    /// is not signed in is not loaded, and BootWatch does not load it: that is said.
    pub(super) fn other_users(&mut self) {
        let Some(list) = self.open(Hive::Lm, PROFILES) else {
            return;
        };
        let me = std::env::var("USERPROFILE").unwrap_or_default();
        for sid in list.subkeys() {
            let Some(profile) = list
                .sub(&sid)
                .and_then(|p| p.text("ProfileImagePath"))
                .map(|p| expand(&p))
            else {
                continue;
            };
            if profile.eq_ignore_ascii_case(&me) {
                continue;
            }
            let who = profile.rsplit('\\').next().unwrap_or(&sid).to_string();
            let person = sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-");
            match open_under(HKEY_USERS, &sid) {
                Opened::Key(k) => self.user_hive(&k, &sid, &who, &profile),
                Opened::Missing if person => self.gaps.push(format!(
                    "account {who}: not signed in, so its registry was not read"
                )),
                Opened::Missing => {}
                Opened::Failed(why) => self.gaps.push(format!("account {who}: {why}")),
            }
            if person {
                self.startup_folder(
                    Kind::OtherUser,
                    &Path::new(&profile).join(STARTUP),
                    &[],
                    Some(&format!("account {who}")),
                );
            }
        }
    }

    fn user_hive(&mut self, hive: &Key, sid: &str, who: &str, profile: &str) {
        let keys = [
            (RUN, None),
            (RUN_ONCE, None),
            (POLICY_RUN, None),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                Some("Shell"),
            ),
            ("Environment", Some("UserInitMprLogonScript")),
            (r"SOFTWARE\Microsoft\Command Processor", Some("AutoRun")),
        ];
        for (path, only) in keys {
            let k = match open_under(hive.0, path) {
                Opened::Key(k) => k,
                Opened::Missing => continue,
                Opened::Failed(why) => {
                    self.gaps.push(format!("account {who}, {path}: {why}"));
                    continue;
                }
            };
            for (name, value) in k.values() {
                if only.is_some_and(|o| !name.eq_ignore_ascii_case(o)) {
                    continue;
                }
                let Some(command) = value.text().filter(|c| !c.trim().is_empty()) else {
                    continue;
                };
                let target = self.target(&expand_for(profile, &command));
                self.push_with(
                    Kind::OtherUser,
                    format!(r"HKU\{sid}\{path}"),
                    name,
                    command,
                    Some(format!("account {who}")),
                    target,
                );
            }
        }
    }

    /// Programs that can be started at the sign-in screen, before anyone signs in.
    pub(super) fn accessibility(&mut self) {
        for (exe, _) in crate::assess::SIGN_IN_TOOLS {
            let path = format!(r"{}\System32\{exe}", self.windir);
            // Not on every edition of Windows (Server Core has few of them).
            if !Path::new(&path).exists() {
                continue;
            }
            self.push_with(
                Kind::Accessibility,
                format!(r"{}\System32", self.windir),
                exe.into(),
                path.clone(),
                Some("can be started at the sign-in screen, as SYSTEM".into()),
                Some(path),
            );
        }
        let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs";
        let Some(k) = self.open(Hive::Lm, base) else {
            return;
        };
        for name in k.subkeys() {
            let Some(s) = self.sub(&k, &name, base) else {
                continue;
            };
            let Some(exe) = s.text("StartExe").filter(|x| x.contains('\\')) else {
                continue; // a setting, not a program
            };
            let args = s.text("StartParams").unwrap_or_default();
            let target = Some(expand(exe.trim().trim_matches('"')));
            self.push_with(
                Kind::Accessibility,
                format!(r"HKLM\{base}"),
                name,
                format!("{exe} {args}").trim().to_string(),
                Some("started by the accessibility settings".into()),
                target,
            );
        }
    }

    /// Libraries that see what is typed at sign-in.
    pub(super) fn sign_in_providers(&mut self) {
        let auth = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication";
        for (which, what) in [
            ("Credential Providers", "a way to sign in"),
            (
                "Credential Provider Filters",
                "decides which ways to sign in are offered",
            ),
            ("PLAP Providers", "a network sign-in before Windows sign-in"),
        ] {
            let base = format!(r"{auth}\{which}");
            let Some(k) = self.open(Hive::Lm, &base) else {
                continue;
            };
            for id in k.subkeys() {
                let Some(s) = self.sub(&k, &id, &base) else {
                    continue;
                };
                let label = s.text("").filter(|l| !l.trim().is_empty());
                let (command, target) = match self.clsid_server(&id, &[Hive::Lm]) {
                    ComServer::File(f) => {
                        let t = self.target(&format!("\"{}\"", f.trim().trim_matches('"')));
                        (f, t)
                    }
                    _ => ("(registered without a file)".into(), None),
                };
                self.push_with(
                    Kind::SignInProvider,
                    format!(r"HKLM\{base}"),
                    match label {
                        Some(l) => format!("{l} {id}"),
                        None => id,
                    },
                    command,
                    Some(what.into()),
                    target,
                );
            }
        }
        let order = r"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order";
        let names = self
            .open(Hive::Lm, order)
            .and_then(|k| k.text("ProviderOrder"))
            .unwrap_or_default();
        for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            let key = format!(r"SYSTEM\CurrentControlSet\Services\{name}\NetworkProvider");
            let Some(dll) = self
                .open(Hive::Lm, &key)
                .and_then(|k| k.text("ProviderPath"))
                .filter(|p| !p.trim().is_empty())
            else {
                continue;
            };
            let target = self.target(&format!("\"{}\"", dll.trim()));
            self.push_with(
                Kind::SignInProvider,
                format!(r"HKLM\{key}"),
                name.into(),
                dll,
                Some("network provider: told about every sign-in, with the password".into()),
                target,
            );
        }
    }

    /// Subkeys of `base` that name a DLL in `value`; a bare file name is in `folder`.
    fn dll_keys(&mut self, kind: Kind, base: &str, value: &str, folder: &str, detail: &str) {
        let Some(k) = self.open(Hive::Lm, base) else {
            return;
        };
        for name in k.subkeys() {
            let Some(s) = self.sub(&k, &name, base) else {
                continue;
            };
            let Some(dll) = s.text(value).filter(|d| !d.trim().is_empty()) else {
                continue;
            };
            let full = expand(dll.trim().trim_matches('"'));
            let target = if full.contains('\\') {
                full
            } else {
                format!(r"{folder}\{full}")
            };
            let mut detail = detail.to_string();
            if s.dword("Enabled") == Some(0) {
                detail.push_str("; turned off");
            }
            self.push_with(
                kind,
                format!(r"HKLM\{base}"),
                name,
                dll,
                Some(detail),
                Some(target),
            );
        }
    }

    pub(super) fn print(&mut self) {
        let print = r"SYSTEM\CurrentControlSet\Control\Print";
        let sys = format!(r"{}\System32", self.windir);
        let loaded = "loaded by the print spooler, as SYSTEM";
        let k = Kind::PrintMonitor;
        self.dll_keys(k, &format!(r"{print}\Monitors"), "Driver", &sys, loaded);
        self.dll_keys(k, &format!(r"{print}\Providers"), "Name", &sys, loaded);
        for (env, folder) in [
            ("Windows x64", "x64"),
            ("Windows ARM64", "arm64"),
            ("Windows NT x86", "w32x86"),
        ] {
            self.dll_keys(
                k,
                &format!(r"{print}\Environments\{env}\Print Processors"),
                "Driver",
                &format!(r"{sys}\spool\prtprocs\{folder}"),
                loaded,
            );
        }
    }

    pub(super) fn time_providers(&mut self) {
        let sys = format!(r"{}\System32", self.windir);
        self.dll_keys(
            Kind::TimeProvider,
            r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders",
            "DllName",
            &sys,
            "loaded by the Windows Time service",
        );
    }

    /// Values of a key that each name a DLL.
    fn dll_values(&mut self, kind: Kind, base: &str, detail: &str) {
        let Some(k) = self.open(Hive::Lm, base) else {
            return;
        };
        for (name, value) in k.values() {
            let Some(dll) = value.text().filter(|d| !d.trim().is_empty()) else {
                continue;
            };
            let target = self.target(&format!("\"{}\"", dll.trim().trim_matches('"')));
            self.push_with(
                kind,
                format!(r"HKLM\{base}"),
                name,
                dll,
                Some(detail.into()),
                target,
            );
        }
    }

    pub(super) fn appcert(&mut self) {
        self.dll_values(
            Kind::AppCert,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
            "loaded into every program that starts another one",
        );
    }

    pub(super) fn netsh(&mut self) {
        for base in [
            r"SOFTWARE\Microsoft\Netsh",
            r"SOFTWARE\WOW6432Node\Microsoft\Netsh",
        ] {
            self.dll_values(Kind::NetshHelper, base, "loaded whenever netsh runs");
        }
    }

    pub(super) fn powershell_profiles(&mut self) {
        let mut folders = vec![
            format!(r"{}\System32\WindowsPowerShell\v1.0", self.windir),
            format!(r"{}\SysWOW64\WindowsPowerShell\v1.0", self.windir),
        ];
        if let Ok(p) = std::env::var("ProgramFiles") {
            folders.push(format!(r"{p}\PowerShell\7"));
        }
        // The Documents folder can be moved, to OneDrive for example.
        let documents = self
            .open(
                Hive::Cu,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            )
            .and_then(|k| k.text("Personal"))
            .map(|p| expand(&p));
        if let Some(d) = documents {
            folders.push(format!(r"{d}\WindowsPowerShell"));
            folders.push(format!(r"{d}\PowerShell"));
        }
        for folder in folders {
            for name in [
                "profile.ps1",
                "Microsoft.PowerShell_profile.ps1",
                "Microsoft.PowerShellISE_profile.ps1",
                "Microsoft.VSCode_profile.ps1",
            ] {
                let path = format!(r"{folder}\{name}");
                if !Path::new(&path).is_file() {
                    continue;
                }
                self.push_with(
                    Kind::PowerShellProfile,
                    folder.clone(),
                    name.into(),
                    path.clone(),
                    Some("runs when PowerShell starts".into()),
                    Some(path),
                );
            }
        }
    }

    pub(super) fn command_autorun(&mut self) {
        for (hive, base) in [
            (Hive::Lm, r"SOFTWARE\Microsoft\Command Processor"),
            (
                Hive::Lm,
                r"SOFTWARE\WOW6432Node\Microsoft\Command Processor",
            ),
            (Hive::Cu, r"SOFTWARE\Microsoft\Command Processor"),
        ] {
            if let Some(k) = self.open(hive, base)
                && let Some(cmd) = k.text("AutoRun").filter(|c| !c.trim().is_empty())
            {
                self.push(
                    Kind::CommandAutoRun,
                    format!(r"{}\{base}", hive.name()),
                    "AutoRun".into(),
                    cmd,
                    Some("runs whenever a Command Prompt starts".into()),
                );
            }
        }
    }

    pub(super) fn screensaver(&mut self) {
        for base in [
            r"Control Panel\Desktop",
            r"SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop",
        ] {
            if let Some(k) = self.open(Hive::Cu, base)
                && let Some(scr) = k.text("SCRNSAVE.EXE").filter(|c| !c.trim().is_empty())
            {
                let target = self.target(&format!("\"{}\"", scr.trim().trim_matches('"')));
                self.push_with(
                    Kind::Screensaver,
                    format!(r"HKCU\{base}"),
                    "SCRNSAVE.EXE".into(),
                    scr,
                    Some("runs when the computer is idle".into()),
                    target,
                );
            }
        }
    }

    /// What opens program files, when it is not Windows' own way.
    pub(super) fn file_types(&mut self) {
        for hive in [Hive::Lm, Hive::Cu] {
            for class in [
                "exefile", "comfile", "batfile", "cmdfile", "piffile", "scrfile",
            ] {
                for verb in ["open", "runas"] {
                    let base = format!(r"SOFTWARE\Classes\{class}\shell\{verb}\command");
                    let Some(cmd) = self
                        .open(hive, &base)
                        .and_then(|k| k.text(""))
                        .filter(|c| !c.trim().is_empty() && !default_handler(c))
                    else {
                        continue;
                    };
                    // Windows runs these two through cmd when they are run as administrator.
                    let shell = format!(r"{}\System32\cmd.exe", self.windir).to_lowercase();
                    if verb == "runas"
                        && ["batfile", "cmdfile"].contains(&class)
                        && expand(&cmd).to_lowercase().replace('"', "")
                            == format!("{shell} /c %1 %*")
                    {
                        continue;
                    }
                    self.push(
                        Kind::FileType,
                        format!(r"{}\{base}", hive.name()),
                        format!("{class} {verb}"),
                        cmd,
                        Some("not the Windows default: runs whenever such a file is opened".into()),
                    );
                }
            }
        }
        // Opened by Windows' own programs with administrator rights: a per-user command here
        // is a known way around the User Account Control question.
        for class in ["ms-settings", "mscfile", "Folder"] {
            let base = format!(r"SOFTWARE\Classes\{class}\shell\open\command");
            if let Some(cmd) = self
                .open(Hive::Cu, &base)
                .and_then(|k| k.text(""))
                .filter(|c| !c.trim().is_empty())
            {
                self.push(
                    Kind::FileType,
                    format!(r"HKCU\{base}"),
                    format!("{class} open"),
                    cmd,
                    Some("not the Windows default: set for this account only".into()),
                );
            }
        }
    }

    /// COM classes of the whole computer that this account replaced with its own file.
    /// Programs that ask for the class load that file instead.
    pub(super) fn com_overrides(&mut self) {
        for (user, machine) in [
            (r"SOFTWARE\Classes\CLSID", r"SOFTWARE\Classes\CLSID"),
            (
                r"SOFTWARE\Classes\WOW6432Node\CLSID",
                r"SOFTWARE\Classes\WOW6432Node\CLSID",
            ),
        ] {
            let Some(k) = self.open(Hive::Cu, user) else {
                continue;
            };
            for id in k.subkeys() {
                let Some(mine) = k.sub(&id) else { continue };
                let Opened::Key(theirs) =
                    open_under(HKEY_LOCAL_MACHINE, &format!(r"{machine}\{id}"))
                else {
                    continue;
                };
                for part in ["InprocServer32", "LocalServer32", "ScriptletURL", "TreatAs"] {
                    let read = |k: &Key| {
                        k.sub(part)
                            .and_then(|s| s.text(""))
                            .filter(|t| !t.trim().is_empty())
                    };
                    let Some(own) = read(&mine) else { continue };
                    let usual = read(&theirs);
                    let same = |a: &str, b: &str| {
                        let n = |s: &str| expand(s.trim()).replace('"', "").to_lowercase();
                        n(a) == n(b)
                    };
                    if usual.as_deref().is_some_and(|u| same(&own, u)) {
                        continue;
                    }
                    let file = matches!(part, "InprocServer32" | "LocalServer32");
                    let quoted = own.trim_start().starts_with('"');
                    let target = file
                        .then(|| {
                            if part == "InprocServer32" && !quoted {
                                self.target(&format!("\"{}\"", own.trim()))
                            } else {
                                self.target(&own)
                            }
                        })
                        .flatten();
                    let detail = match usual {
                        Some(u) => format!("used by this account in place of {u}"),
                        None => format!("{part} added for this account to a class of Windows"),
                    };
                    let label = theirs.text("").filter(|l| !l.trim().is_empty());
                    self.push_with(
                        Kind::ComOverride,
                        format!(r"HKCU\{user}"),
                        match label {
                            Some(l) => format!("{l} {id} {part}"),
                            None => format!("{id} {part}"),
                        },
                        own,
                        Some(detail),
                        target,
                    );
                }
            }
        }
    }

    pub(super) fn office(&mut self) {
        // A key Office reads although nothing legitimate creates it.
        for hive in [Hive::Lm, Hive::Cu] {
            let base = r"SOFTWARE\Microsoft\Office test\Special\Perf";
            if let Some(dll) = self
                .open(hive, base)
                .and_then(|k| k.text(""))
                .filter(|d| !d.trim().is_empty())
            {
                let target = self.target(&format!("\"{}\"", dll.trim().trim_matches('"')));
                self.push_with(
                    Kind::Office,
                    format!(r"{}\{base}", hive.name()),
                    "Office test".into(),
                    dll,
                    Some("loaded whenever an Office program starts".into()),
                    target,
                );
            }
        }
        for app in ["Word", "Excel", "PowerPoint", "Outlook", "Access"] {
            for (hive, soft) in [
                (Hive::Lm, "SOFTWARE"),
                (Hive::Lm, r"SOFTWARE\WOW6432Node"),
                (Hive::Cu, "SOFTWARE"),
            ] {
                let base = format!(r"{soft}\Microsoft\Office\{app}\Addins");
                let Some(k) = self.open(hive, &base) else {
                    continue;
                };
                for id in k.subkeys() {
                    let Some(s) = k.sub(&id) else { continue };
                    // Bit 2: loaded when the program starts.
                    if s.dword("LoadBehavior").unwrap_or(0) & 2 == 0 {
                        continue;
                    }
                    let manifest = s.text("Manifest").filter(|m| !m.trim().is_empty());
                    let (command, target) = match manifest {
                        Some(m) => {
                            // file:///C:/x/a.vsto|vstolocal
                            let p = m.split('|').next().unwrap_or(&m);
                            let p = p.strip_prefix("file:///").unwrap_or(p).replace('/', "\\");
                            let t = p.contains(":\\").then_some(p);
                            (m, t)
                        }
                        None => match self.prog_id_server(&id) {
                            Some(f) => {
                                let t = self.target(&format!("\"{}\"", f.trim().trim_matches('"')));
                                (f, t)
                            }
                            None => (format!("COM add-in {id}"), None),
                        },
                    };
                    self.push_with(
                        Kind::Office,
                        format!(r"{}\{base}", hive.name()),
                        id,
                        command,
                        Some(format!("add-in loaded when {app} starts")),
                        target,
                    );
                }
            }
        }
        // Documents and add-ins that Word and Excel open by themselves.
        let Ok(appdata) = std::env::var("APPDATA") else {
            return;
        };
        for rel in [r"Microsoft\Word\STARTUP", r"Microsoft\Excel\XLSTART"] {
            self.startup_folder(
                Kind::Office,
                &Path::new(&appdata).join(rel),
                &[],
                Some("opened when the program starts"),
            );
        }
    }

    fn prog_id_server(&self, prog_id: &str) -> Option<String> {
        [Hive::Cu, Hive::Lm].iter().find_map(|h| {
            let Opened::Key(k) =
                open_under(h.handle(), &format!(r"SOFTWARE\Classes\{prog_id}\CLSID"))
            else {
                return None;
            };
            match self.clsid_server(&k.text("")?, &[Hive::Cu, Hive::Lm]) {
                ComServer::File(f) => Some(f),
                _ => None,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_actions() {
        // From a Windows 11 PC: three actions, all of them restarts.
        let mut raw = vec![
            0x80, 0x70, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 20, 0, 0, 0,
        ];
        raw.extend([1, 0, 0, 0, 0xC0, 0xD4, 1, 0]);
        raw.extend([1, 0, 0, 0, 0xE0, 0x93, 4, 0]);
        raw.extend([0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(!runs_on_failure(&raw));
        raw[28] = 3;
        assert!(runs_on_failure(&raw));
        assert!(!runs_on_failure(&raw[..10]));
        // a count that is a lie does not read past the end
        raw[12] = 255;
        raw[28] = 1;
        assert!(!runs_on_failure(&raw));
    }

    #[test]
    fn handlers_and_other_accounts() {
        assert!(default_handler("\"%1\" %*") && default_handler("\"%1\" /S"));
        assert!(!default_handler(r#""C:\x\hook.exe" "%1" %*"#));
        assert_eq!(
            expand_for(
                r"C:\Users\ann",
                r"%LocalAppData%\App\a.exe -p %USERPROFILE%"
            ),
            r"C:\Users\ann\AppData\Local\App\a.exe -p C:\Users\ann"
        );
    }
}
