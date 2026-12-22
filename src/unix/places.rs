//! The less common places a Linux system starts something from, and the check of every
//! file against the package it came with.

use super::*;
use crate::dpkg;
use crate::model::Package;
use std::collections::{BTreeMap, HashSet};

const UNIT_ROOTS: [&str; 5] = ["etc", "run", "usr/local/lib", "usr/lib", "lib"];

/// The programs one udev rule line runs: `RUN+="..."`, `PROGRAM=="..."` and
/// `IMPORT{program}="..."`. `RUN{builtin}` runs no program.
pub(super) fn udev_programs(line: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('"') {
        let key = rest[..open]
            .rsplit(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches(['=', '+', ':', '!', '-', ' ']);
        // A quote inside the value is written \".
        let body = &rest[open + 1..];
        let mut end = body.len();
        let mut escaped = false;
        for (i, c) in body.char_indices() {
            match c {
                '\\' if !escaped => escaped = true,
                '"' if !escaped => {
                    end = i;
                    break;
                }
                _ => escaped = false,
            }
        }
        let value = body[..end].replace("\\\"", "\"");
        let when = match key {
            "RUN" | "RUN{program}" => Some("runs"),
            "PROGRAM" => Some("is asked"),
            "IMPORT{program}" => Some("is asked for properties"),
            _ => None,
        };
        if let Some(w) = when
            && !value.trim().is_empty()
        {
            out.push((w, value));
        }
        rest = body.get(end + 1..).unwrap_or("");
    }
    out
}

/// One line of a PAM file: the module, and its arguments.
pub(super) fn pam_module(line: &str) -> Option<(String, String)> {
    let line = line.split('#').next()?.trim();
    // `auth [success=1 default=ignore] pam_unix.so nullok`: the control can hold spaces.
    let flat = match (line.find('['), line.find(']')) {
        (Some(a), Some(b)) if a < b => format!("{} x {}", &line[..a], &line[b + 1..]),
        _ => line.to_string(),
    };
    let mut words = flat.split_whitespace();
    let kind = words.next()?.trim_start_matches('-');
    if !matches!(kind, "auth" | "account" | "password" | "session") {
        return None;
    }
    let control = words.next()?;
    if matches!(control, "include" | "substack") {
        return None;
    }
    let module = words.next()?.to_string();
    Some((module, words.collect::<Vec<_>>().join(" ")))
}

impl Linux<'_> {
    /// Every file in a folder that is run. `all` false: only names with this ending.
    fn scripts_in(&mut self, kind: Kind, dir: &str, ending: &str, detail: &str) {
        for (name, p) in list(&self.root.join(dir), dir, &mut self.gaps) {
            if name.starts_with('.') || name == "README" || !name.ends_with(ending) {
                continue;
            }
            let rel = format!("{dir}/{name}");
            let real = self.root.join(resolve(&self.root, &rel));
            if p.is_dir() || !real.is_file() {
                continue;
            }
            self.add_file(kind, &rel, Some(detail.into()));
        }
    }

    /// The files of a folder that several places can hold: the first place wins, and a
    /// link to /dev/null turns a file off.
    fn layered(&mut self, sub: &str, ending: &str) -> Vec<String> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut folders: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for base in UNIT_ROOTS {
            let dir = format!("{base}/{sub}");
            if !folders.insert(resolve(&self.root, &dir)) {
                continue; // /lib is often /usr/lib
            }
            for (name, _) in list(&self.root.join(&dir), &dir, &mut self.gaps) {
                if !name.ends_with(ending) || !seen.insert(name.clone()) {
                    continue;
                }
                let rel = format!("{dir}/{name}");
                if resolve(&self.root, &rel) != "dev/null" {
                    out.push(rel);
                }
            }
        }
        out
    }

    fn text(&mut self, rel: &str) -> Option<String> {
        let real = self.root.join(resolve(&self.root, rel));
        read(&real, rel, &mut self.gaps)
    }

    pub(super) fn anacron(&mut self) {
        let Some(text) = self.text("etc/anacrontab") else {
            return;
        };
        for line in text.lines().map(str::trim) {
            let words: Vec<&str> = line.split_whitespace().collect();
            if line.starts_with('#') || words.len() < 4 || words[0].contains('=') {
                continue;
            }
            self.add(
                Kind::Anacron,
                "/etc/anacrontab".into(),
                words[2].into(),
                words[3..].join(" "),
                Some(format!("every {} days, as root", words[0].replace('@', ""))),
            );
            self.defined_by(vec!["etc/anacrontab".into()]);
        }
    }

    pub(super) fn at_jobs(&mut self) {
        for dir in ["var/spool/cron/atjobs", "var/spool/at", "var/spool/atjobs"] {
            // a00001019f3b8c: queue letter, job number, time
            for (name, p) in list(&self.root.join(dir), dir, &mut self.gaps) {
                if p.is_file() && !name.starts_with('.') {
                    self.add_file(
                        Kind::AtJob,
                        &format!("{dir}/{name}"),
                        Some("runs once, at its set time".into()),
                    );
                }
            }
        }
    }

    pub(super) fn generators(&mut self) {
        for (sub, detail) in [
            (
                "systemd/system-generators",
                "runs early in every boot, as root",
            ),
            ("systemd/user-generators", "runs when a user session starts"),
            (
                "systemd/system-environment-generators",
                "sets the environment of every service",
            ),
            (
                "systemd/user-environment-generators",
                "sets the environment of user sessions",
            ),
        ] {
            for rel in self.layered(sub, "") {
                self.add_file(Kind::Generator, &rel, Some(detail.into()));
            }
        }
    }

    pub(super) fn udev(&mut self) {
        for rel in self.layered("udev/rules.d", ".rules") {
            let Some(text) = self.text(&rel) else {
                continue;
            };
            let text = text.replace("\\\n", " ");
            for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                for (when, command) in udev_programs(line) {
                    // A bare name is in udev's own folder.
                    let first = command.split_whitespace().next().unwrap_or("");
                    let full = if first.contains('/') {
                        command.clone()
                    } else {
                        ["usr/lib/udev", "lib/udev"]
                            .iter()
                            .find(|d| self.root.join(d).join(first).exists())
                            .map_or(command.clone(), |d| format!("/{d}/{command}"))
                    };
                    let name = rel.rsplit('/').next().unwrap_or(&rel).to_string();
                    let folder = shown(rel.rsplit_once('/').map_or("", |(d, _)| d));
                    self.add(
                        Kind::Udev,
                        folder,
                        format!("{name}: {first}"),
                        full,
                        Some(format!("{when} on a device event, as root")),
                    );
                    self.defined_by(vec![rel.clone()]);
                }
            }
        }
    }

    pub(super) fn kernel_modules(&mut self) {
        let mut files = vec!["etc/modules".to_string()];
        files.extend(self.layered("modules-load.d", ".conf"));
        let mut read_already = HashSet::new();
        for rel in files {
            // /etc/modules-load.d/modules.conf is a link to /etc/modules on Debian.
            if !read_already.insert(resolve(&self.root, &rel)) {
                continue;
            }
            let Some(text) = self.text(&rel) else {
                continue;
            };
            for line in text.lines().map(str::trim) {
                let Some(module) = line
                    .split_whitespace()
                    .next()
                    .filter(|m| !m.starts_with(['#', ';']))
                else {
                    continue;
                };
                self.entries.push(Entry {
                    kind: Kind::KernelModule,
                    location: shown(&rel),
                    name: module.into(),
                    command: line.into(),
                    detail: Some("loaded into the kernel at boot".into()),
                    file: None,
                    definition: None,
                    packaged: false,
                });
                self.defined_by(vec![rel.clone()]);
            }
        }
        for rel in self.layered("modprobe.d", ".conf") {
            let Some(text) = self.text(&rel) else {
                continue;
            };
            let text = text.replace("\\\n", " ");
            for line in text.lines().map(str::trim) {
                let mut words = line.split_whitespace();
                let (Some(verb @ ("install" | "remove")), Some(module)) =
                    (words.next(), words.next())
                else {
                    continue;
                };
                let command = words.collect::<Vec<_>>().join(" ");
                self.add(
                    Kind::KernelModule,
                    shown(&rel),
                    format!("{verb} {module}"),
                    command,
                    Some(format!("runs instead of the {verb} of the module {module}")),
                );
                self.defined_by(vec![rel.clone()]);
            }
        }
    }

    /// One entry for each module the sign-in files use, with the files that use it. The
    /// definition covers every line that names it, arguments included.
    pub(super) fn pam(&mut self) {
        use sha2::{Digest, Sha256};
        let mut files: Vec<String> =
            list(&self.root.join("etc/pam.d"), "etc/pam.d", &mut self.gaps)
                .into_iter()
                .filter(|(n, p)| p.is_file() && !n.starts_with('.') && !n.contains(".dpkg-"))
                .map(|(n, _)| format!("etc/pam.d/{n}"))
                .collect();
        files.push("etc/pam.conf".into());
        // module -> (files using it, all its lines)
        let mut modules: BTreeMap<String, (Vec<String>, String)> = BTreeMap::new();
        let mut commands = Vec::new();
        for rel in &files {
            let Some(text) = self.text(rel) else {
                continue;
            };
            let short = rel.rsplit('/').next().unwrap_or(rel).to_string();
            for line in text.replace("\\\n", " ").lines() {
                // /etc/pam.conf has the service's name first.
                let line = if rel == "etc/pam.conf" {
                    line.trim()
                        .split_once(char::is_whitespace)
                        .map_or("", |x| x.1)
                } else {
                    line
                };
                let Some((module, args)) = pam_module(line) else {
                    continue;
                };
                if module.ends_with("pam_exec.so") {
                    // pam_exec.so [options] /path/program [arguments]
                    if let Some(at) = args.find('/').filter(|_| !args.starts_with("log=")) {
                        commands.push((rel.clone(), args[at..].to_string()));
                    }
                }
                let m = modules.entry(module).or_default();
                if !m.0.contains(&short) {
                    m.0.push(short.clone());
                }
                m.1.push_str(&format!("{short}\0{}\0", line.trim()));
            }
        }
        for (module, (used_by, lines)) in modules {
            let rel = if module.starts_with('/') {
                Some(module.clone())
            } else {
                self.pam_folders()
                    .iter()
                    .map(|d| format!("{d}/{module}"))
                    .find(|r| self.root.join(resolve(&self.root, r)).is_file())
            };
            let file = rel.as_deref().map(|r| self.file(r));
            let digest = Sha256::digest(lines.as_bytes());
            self.entries.push(Entry {
                kind: Kind::Pam,
                location: "/etc/pam.d".into(),
                name: module.clone(),
                command: rel.map_or(module, |r| shown(&r)),
                detail: Some(format!("used by {}", used_by.join(", "))),
                file,
                definition: Some(digest.iter().map(|b| format!("{b:02x}")).collect()),
                packaged: false,
            });
            // The files are put together by pam-auth-update, so no package owns them all:
            // the module itself is what is checked.
            self.defined_by(Vec::new());
        }
        for (rel, command) in commands {
            self.add(
                Kind::Pam,
                shown(&rel),
                "pam_exec.so".into(),
                command,
                Some("runs at every sign-in this file is for".into()),
            );
            self.defined_by(vec![rel]);
        }
    }

    fn pam_folders(&self) -> Vec<String> {
        let mut v = vec![
            "usr/lib/security".to_string(),
            "usr/lib64/security".into(),
            "lib/security".into(),
            "lib64/security".into(),
        ];
        // Debian: one folder for each architecture, /usr/lib/x86_64-linux-gnu/security.
        for base in ["usr/lib", "lib"] {
            for (name, _) in list(&self.root.join(base), base, &mut Vec::new()) {
                if name.contains("-linux-") {
                    v.push(format!("{base}/{name}/security"));
                }
            }
        }
        v
    }

    pub(super) fn network_hooks(&mut self) {
        let k = Kind::NetworkHook;
        let detail = "runs when the network changes, as root";
        for base in ["etc", "usr/lib"] {
            for sub in ["", "/pre-up.d", "/pre-down.d", "/no-wait.d"] {
                let dir = format!("{base}/NetworkManager/dispatcher.d{sub}");
                self.scripts_in(k, &dir, "", detail);
            }
            for state in [
                "routable",
                "dormant",
                "no-carrier",
                "off",
                "carrier",
                "degraded",
                "configuring",
                "configured",
            ] {
                let dir = format!("{base}/networkd-dispatcher/{state}.d");
                self.scripts_in(k, &dir, "", detail);
            }
        }
        for dir in [
            "etc/network/if-pre-up.d",
            "etc/network/if-up.d",
            "etc/network/if-down.d",
            "etc/network/if-post-down.d",
            "etc/ppp/ip-up.d",
            "etc/ppp/ip-down.d",
            "etc/dhcp/dhclient-enter-hooks.d",
            "etc/dhcp/dhclient-exit-hooks.d",
        ] {
            self.scripts_in(k, dir, "", detail);
        }
        // `up command` lines of ifupdown.
        let mut files = vec!["etc/network/interfaces".to_string()];
        let dir = "etc/network/interfaces.d";
        for (name, p) in list(&self.root.join(dir), dir, &mut self.gaps) {
            if p.is_file() {
                files.push(format!("{dir}/{name}"));
            }
        }
        for rel in files {
            let Some(text) = self.text(&rel) else {
                continue;
            };
            for line in text.lines().map(str::trim) {
                if let Some((word, command)) = line.split_once(char::is_whitespace)
                    && matches!(
                        word,
                        "pre-up" | "up" | "post-up" | "down" | "pre-down" | "post-down"
                    )
                {
                    self.add(
                        k,
                        shown(&rel),
                        word.into(),
                        command.trim().into(),
                        Some(detail.into()),
                    );
                    self.defined_by(vec![rel.clone()]);
                }
            }
        }
    }

    pub(super) fn login_messages(&mut self) {
        self.scripts_in(
            Kind::LoginMessage,
            "etc/update-motd.d",
            "",
            "runs at every sign-in over SSH or on a console, as root",
        );
    }

    /// Files run when a graphical or SSH session starts, and shell files that run even when
    /// the shell is not an interactive one.
    pub(super) fn sessions(&mut self) {
        let k = Kind::SessionScript;
        for dir in [
            "etc/X11/Xsession.d",
            "etc/X11/xinit/xinitrc.d",
            "etc/fish/conf.d",
        ] {
            self.scripts_in(k, dir, "", "runs when a session starts");
        }
        let mut files: Vec<String> = [
            "etc/X11/Xsession",
            "etc/X11/xinit/xinitrc",
            "etc/ssh/sshrc",
            "etc/zsh/zshenv",
            "etc/zsh/zlogin",
            "etc/zshenv",
            "etc/fish/config.fish",
            "etc/bash.bash_logout",
        ]
        .map(String::from)
        .to_vec();
        for h in self.homes() {
            for f in [
                ".xinitrc",
                ".xsession",
                ".xsessionrc",
                ".xprofile",
                ".Xclients",
                ".ssh/rc",
                ".zshenv",
                ".zlogout",
                ".bash_logout",
            ] {
                files.push(format!("{h}/{f}"));
            }
            for sub in [
                ".config/plasma-workspace/env",
                ".config/plasma-workspace/shutdown",
                ".config/fish/conf.d",
            ] {
                self.scripts_in(k, &format!("{h}/{sub}"), "", "runs when a session starts");
            }
        }
        for rel in files {
            match std::fs::metadata(self.root.join(resolve(&self.root, &rel))) {
                Ok(m) if m.is_file() => {
                    self.add_file(k, &rel, Some("runs when a session starts or ends".into()))
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => self.gaps.push(format!("{}: {}", shown(&rel), reason(&e))),
            }
        }
    }

    /// Marks every file that an installed package brought, and whether it was changed since.
    pub(super) fn check_packages(&mut self) {
        if !dpkg::present(&self.root) {
            return;
        }
        // Each file as the entries show it, and where it really is.
        let mut real: HashMap<String, String> = HashMap::new();
        let shown_paths = self
            .entries
            .iter()
            .filter_map(|e| e.file.as_ref())
            .filter(|f| f.exists)
            .map(|f| f.path.clone())
            .chain(self.origins.values().flatten().map(|r| shown(r)));
        for p in shown_paths {
            let rel = resolve(&self.root, &p);
            real.insert(p, rel);
        }
        let wanted: HashSet<String> = real.values().cloned().collect();
        let owned = dpkg::owners(&self.root, &wanted);
        let mut checked: HashMap<&str, Package> = HashMap::new();
        for (rel, o) in &owned {
            // A file that cannot be read cannot be called changed.
            let Some(md5) = dpkg::md5_of(&self.root.join(rel)) else {
                continue;
            };
            checked.insert(
                rel,
                Package {
                    name: o.package.clone(),
                    intact: md5 == o.md5,
                    config: o.config,
                },
            );
        }
        let look = |p: &str| real.get(p).and_then(|r| checked.get(r.as_str()));
        for (i, e) in self.entries.iter_mut().enumerate() {
            let intact = |p: &str| look(p).is_some_and(|k| k.intact);
            let defined = self
                .origins
                .get(&i)
                .is_some_and(|files| files.iter().all(|f| intact(&shown(f))));
            if let Some(f) = &mut e.file {
                f.package = look(&f.path).cloned();
            }
            // Nothing to compare with is not the same as unchanged.
            let ran = match &e.file {
                Some(f) => f.package.as_ref().is_some_and(|k| k.intact),
                None => self.origins.get(&i).is_some_and(|f| !f.is_empty()),
            };
            e.packaged = defined && ran;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udev_lines() {
        let got = udev_programs(
            r#"ACTION=="add", SUBSYSTEM=="usb", ATTR{idVendor}=="0a, b", RUN+="/opt/x \"a b\" --up", RUN{builtin}+="kmod load", PROGRAM=="helper %k""#,
        );
        assert_eq!(
            got,
            [
                ("runs", r#"/opt/x "a b" --up"#.to_string()),
                ("is asked", "helper %k".to_string())
            ]
        );
        assert!(udev_programs("ENV{RUN_ME}=\"/bin/x\"").is_empty());
        assert!(udev_programs("RUN+=\"unfinished").len() == 1);
    }

    #[test]
    fn pam_lines() {
        assert_eq!(
            pam_module("auth [success=1 default=ignore] pam_unix.so nullok"),
            Some(("pam_unix.so".into(), "nullok".into()))
        );
        assert_eq!(
            pam_module("-session optional /tmp/x.so # note"),
            Some(("/tmp/x.so".into(), String::new()))
        );
        for no in [
            "@include common-auth",
            "# auth x y.so",
            "auth include system-auth",
            "",
        ] {
            assert_eq!(pam_module(no), None, "{no}");
        }
    }
}
