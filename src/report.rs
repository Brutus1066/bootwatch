//! Prints snapshots and changes for people (colours when the terminal supports them;
//! NO_COLOR and redirected output are respected by anstream), as Markdown, or as JSON.

use crate::assess::{self, Change, ChangeKind, Diff};
use crate::model::{Entry, Kind, Signature, Snapshot};
use anstream::println;
use anstyle::{AnsiColor, Style};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const GREEN: Style = AnsiColor::BrightGreen.on_default().bold();
const RED: Style = AnsiColor::BrightRed.on_default().bold();
const YELLOW: Style = AnsiColor::BrightYellow.on_default().bold();
const CYAN: Style = AnsiColor::BrightCyan.on_default();

/// Commands longer than this are cut short unless --all is given.
const SHORT: usize = 150;

const LOGO: [&str; 5] = [
    r" ____              _  __        __    _       _     ",
    r"| __ )  ___   ___ | |_\ \      / /_ _| |_ ___| |__  ",
    r"|  _ \ / _ \ / _ \| __|\ \ /\ / / _` | __/ __| '_ \ ",
    r"| |_) | (_) | (_) | |_  \ V  V / (_| | || (__| | | |",
    r"|____/ \___/ \___/ \__|  \_/\_/ \__,_|\__\___|_| |_|",
];
const GRADIENT: [AnsiColor; 5] = [
    AnsiColor::BrightGreen,
    AnsiColor::Green,
    AnsiColor::BrightCyan,
    AnsiColor::Cyan,
    AnsiColor::BrightBlue,
];

pub fn banner(subtitle: &str) {
    println!();
    for (line, colour) in LOGO.iter().zip(GRADIENT) {
        let style = colour.on_default().bold();
        println!("  {style}{}{style:#}", line.trim_end());
    }
    println!(
        "  {DIM}v{}  |  {subtitle}  |  kindware.dev{DIM:#}",
        env!("CARGO_PKG_VERSION")
    );
    println!();
}

fn label(name: &str) -> String {
    format!("  {DIM}{name:<10}{DIM:#} ")
}

/// Names and commands come from the computer being checked: control characters could steer
/// the terminal, and invisible or right-to-left ones could make a name look like another.
fn plain(s: &str) -> String {
    s.chars()
        .map(|c| {
            let hidden = c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{061c}' | '\u{feff}');
            if hidden { '\u{fffd}' } else { c }
        })
        .collect()
}

/// The entry with every text safe to print.
fn printable(e: &Entry) -> Entry {
    let mut e = e.clone();
    for s in [&mut e.location, &mut e.name, &mut e.command] {
        *s = plain(s);
    }
    e.detail = e.detail.as_deref().map(plain);
    if let Some(f) = &mut e.file {
        f.path = plain(&f.path);
        if let Signature::Signed { by, .. } = &mut f.signature {
            *by = plain(by);
        }
        if let Some(p) = &mut f.package {
            p.name = plain(&p.name);
        }
    }
    e
}

fn cut(s: &str, all: bool) -> String {
    let s = &plain(s);
    if all || s.chars().count() <= SHORT {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(SHORT - 3).collect::<String>())
    }
}

/// "2026-12-12T03:20:26Z" -> "2026-12-12 03:20 UTC".
pub fn when(ts: &str) -> String {
    match ts.parse::<jiff::Timestamp>() {
        Ok(t) => t.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        Err(_) => ts.to_string(),
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Short names for the counts line.
fn short_kind(k: Kind) -> &'static str {
    match k {
        Kind::Run => "Run keys",
        Kind::RunOnce => "RunOnce",
        Kind::StartupFolder => "Startup folder",
        Kind::Service => "Services",
        Kind::Driver => "Drivers",
        Kind::Task => "Tasks",
        Kind::Winlogon => "Winlogon",
        Kind::BootExecute => "Boot-time",
        Kind::Ifeo => "IFEO",
        Kind::AppInit => "AppInit",
        Kind::ActiveSetup => "Active Setup",
        Kind::Lsa => "LSA",
        Kind::WmiSubscription => "WMI",
        Kind::Systemd => "systemd",
        Kind::Cron => "cron",
        Kind::Autostart => "Autostart",
        Kind::InitScript => "init.d",
        Kind::RcLocal => "rc.local",
        Kind::Preload => "ld.so.preload",
        Kind::ShellStartup => "Shell startup",
        Kind::TriggerService => "Triggered",
        Kind::RecoveryCommand => "Recovery",
        Kind::LogonScript => "Logon scripts",
        Kind::OtherUser => "Other accounts",
        Kind::Accessibility => "Sign-in tools",
        Kind::SignInProvider => "Sign-in",
        Kind::PrintMonitor => "Print",
        Kind::TimeProvider => "Time",
        Kind::AppCert => "AppCert",
        Kind::NetshHelper => "Netsh",
        Kind::PowerShellProfile => "PS profiles",
        Kind::CommandAutoRun => "cmd AutoRun",
        Kind::Screensaver => "Screensaver",
        Kind::FileType => "File types",
        Kind::ComOverride => "COM overrides",
        Kind::Office => "Office",
        Kind::Anacron => "anacron",
        Kind::AtJob => "at",
        Kind::Generator => "Generators",
        Kind::Udev => "udev",
        Kind::KernelModule => "Kernel modules",
        Kind::Pam => "PAM",
        Kind::NetworkHook => "Network scripts",
        Kind::LoginMessage => "motd",
        Kind::SessionScript => "Session scripts",
    }
}

fn counts(s: &Snapshot) -> BTreeMap<Kind, usize> {
    let mut m = BTreeMap::new();
    for e in &s.entries {
        *m.entry(e.kind).or_insert(0) += 1;
    }
    m
}

fn system_line(s: &Snapshot) -> String {
    let os = match s.os.as_str() {
        "windows" => "Windows",
        "linux" => "Linux",
        o => o,
    };
    let rights = match (s.os.as_str(), s.elevated) {
        ("windows", true) => "as administrator",
        ("windows", false) => "not as administrator",
        (_, true) => "as root",
        (_, false) => "not as root",
    };
    if s.scope == "this computer" {
        format!("{os}, this computer, {rights}")
    } else {
        format!("{os}, {}", s.scope)
    }
}

pub fn summary(s: &Snapshot, all: bool) {
    println!("{}{}", label("System"), system_line(s));
    let parts: Vec<String> = counts(s)
        .into_iter()
        .map(|(k, n)| format!("{} {n}", short_kind(k)))
        .collect();
    println!(
        "{}{BOLD}{}{BOLD:#}  {DIM}{}{DIM:#}",
        label("Entries"),
        s.entries.len(),
        parts.join(", ")
    );
    let flagged = s
        .entries
        .iter()
        .filter(|e| !assess::flags(e).is_empty())
        .count();
    let style = if flagged > 0 { YELLOW } else { GREEN };
    let hint = if flagged > 0 {
        "worth a look (see below)"
    } else {
        "nothing stood out"
    };
    println!(
        "{}{style}{flagged}{style:#} {DIM}{hint}{DIM:#}",
        label("Flagged")
    );
    if !s.gaps.is_empty() {
        println!(
            "{}{YELLOW}{}{YELLOW:#} could not be read:",
            label("Unreadable"),
            plural(s.gaps.len(), "place", "places")
        );
        let shown = if all { s.gaps.len() } else { 5 };
        for g in s.gaps.iter().take(shown) {
            println!("             {DIM}{}{DIM:#}", plain(g));
        }
        if s.gaps.len() > shown {
            println!(
                "             {DIM}...and {} more (--all lists them){DIM:#}",
                s.gaps.len() - shown
            );
        }
        if !s.elevated {
            let how = if s.os == "windows" {
                "from an administrator terminal"
            } else {
                "with sudo"
            };
            println!("             {DIM}Run it {how} to read these too.{DIM:#}");
        }
    }
    println!();
}

fn signature_text(e: &Entry) -> (Style, String) {
    match &e.file {
        None if e.kind == Kind::WmiSubscription
            && !crate::wmi::runs_code(crate::wmi::class_of(e)) =>
        {
            (DIM, "runs no program".into())
        }
        None => (DIM, "no file found".into()),
        Some(f) if !f.exists => (RED, "file missing".into()),
        Some(f) => match &f.signature {
            Signature::Signed { by, catalog } => (
                GREEN,
                if *catalog {
                    format!("signed by {by} (catalog)")
                } else {
                    format!("signed by {by}")
                },
            ),
            Signature::Unsigned => (YELLOW, "not signed".into()),
            Signature::Invalid { .. } => (RED, "bad signature".into()),
            Signature::NotChecked if f.package.is_some() => {
                let p = f.package.as_ref().map_or("", |p| p.name.as_str());
                match f.package.as_ref() {
                    Some(k) if k.intact => (GREEN, format!("from package {p}")),
                    Some(k) if k.config => (DIM, format!("settings file of {p}, edited")),
                    _ => (RED, format!("not as package {p} installed it")),
                }
            }
            Signature::NotChecked => (
                DIM,
                f.sha256
                    .as_deref()
                    .map_or("not hashed".into(), |h| format!("sha256 {}", &h[..12])),
            ),
        },
    }
}

fn where_line(e: &Entry) -> Option<String> {
    let location = match e.kind {
        // The same long key for every service and driver: not worth repeating.
        Kind::Service | Kind::Driver => None,
        _ => Some(e.location.clone()),
    };
    match (location, e.detail.as_deref().filter(|d| !d.is_empty())) {
        (Some(l), Some(d)) => Some(format!("{l}; {d}")),
        (Some(l), None) => Some(l),
        (None, Some(d)) => Some(d.to_string()),
        (None, None) => None,
    }
}

fn print_entry(e: &Entry, flags: &[String], all: bool, indent: &str, show_kind: bool) {
    let e = &printable(e);
    let (style, sig) = signature_text(e);
    if show_kind {
        println!(
            "{indent}{DIM}{}{DIM:#}  {BOLD}{}{BOLD:#}  {style}{sig}{style:#}",
            e.kind.label(),
            e.name
        );
    } else {
        println!("{indent}{BOLD}{}{BOLD:#}  {style}{sig}{style:#}", e.name);
    }
    println!("{indent}  {CYAN}{}{CYAN:#}", cut(&e.command, all));
    if let Some(w) = where_line(e) {
        println!("{indent}  {DIM}{}{DIM:#}", cut(&w, all));
    }
    if all && let Some(f) = &e.file {
        if f.path != e.command.trim_matches('"') {
            println!("{indent}  {DIM}file: {}{DIM:#}", f.path);
        }
        if let Some(h) = &f.sha256 {
            println!("{indent}  {DIM}sha256: {h}{DIM:#}");
        }
    }
    if all {
        println!(
            "{indent}  {DIM}technique: {} (attack.mitre.org){DIM:#}",
            e.kind.technique()
        );
    }
    for f in flags {
        println!("{indent}  {YELLOW}! {}{YELLOW:#}", plain(f));
    }
}

/// Every entry, grouped by kind. Microsoft's own signed entries with no flags are left out
/// unless `all`.
pub fn list(s: &Snapshot, all: bool) {
    let mut hidden = 0;
    let mut last = None;
    for e in &s.entries {
        let flags = assess::flags(e);
        if !all && flags.is_empty() && assess::is_the_systems(e) {
            hidden += 1;
            continue;
        }
        if last != Some(e.kind) {
            let n = s.entries.iter().filter(|x| x.kind == e.kind).count();
            println!("  {BOLD}{}{BOLD:#} {DIM}({n}){DIM:#}", e.kind.label());
            last = Some(e.kind);
        }
        print_entry(e, &flags, all, "    ", false);
    }
    if last.is_none() {
        println!("  {DIM}Nothing to show.{DIM:#}");
    }
    if hidden > 0 {
        println!();
        println!(
            "  {DIM}{} {} and with nothing flagged are not shown: --all shows them.{DIM:#}",
            plural(hidden, "entry", "entries"),
            if s.os == "windows" {
                "signed by Microsoft"
            } else {
                "unchanged from an installed package"
            }
        );
    }
    println!();
}

/// The flagged entries, leaving out those already shown as changes.
pub fn flagged(s: &Snapshot, d: Option<&Diff>, all: bool) {
    let shown: std::collections::HashSet<String> = d
        .map(|d| d.changes.iter().map(|c| c.entry.id()).collect())
        .unwrap_or_default();
    let list: Vec<(&Entry, Vec<String>)> = s
        .entries
        .iter()
        .filter(|e| !shown.contains(&e.id()))
        .map(|e| (e, assess::flags(e)))
        .filter(|(_, f)| !f.is_empty())
        .collect();
    if list.is_empty() {
        return;
    }
    let title = if d.is_some() {
        "Also worth a look (unchanged since the baseline)"
    } else {
        "Worth a look"
    };
    println!(
        "  {BOLD}{title}{BOLD:#} {DIM}(a flag is a reason to check, not proof of harm){DIM:#}"
    );
    for (e, f) in list {
        print_entry(e, &f, all, "    ", true);
    }
    println!();
}

fn change_tag(k: ChangeKind) -> (Style, &'static str) {
    match k {
        ChangeKind::New => (RED, "+ NEW    "),
        ChangeKind::Changed => (YELLOW, "~ CHANGED"),
        ChangeKind::Removed => (CYAN, "- REMOVED"),
        ChangeKind::Updated => (DIM, "~ UPDATED"),
        ChangeKind::Unchecked => (YELLOW, "? UNREAD "),
    }
}

fn print_change(c: &Change, all: bool) {
    let (style, tag) = change_tag(c.change);
    let entry = &printable(&c.entry);
    let (sig_style, sig) = signature_text(entry);
    println!(
        "    {style}{tag}{style:#} {DIM}{}{DIM:#}  {BOLD}{}{BOLD:#}  {sig_style}{sig}{sig_style:#}",
        entry.kind.label(),
        entry.name
    );
    println!("              {CYAN}{}{CYAN:#}", cut(&entry.command, all));
    if let Some(w) = where_line(entry) {
        println!("              {DIM}{}{DIM:#}", cut(&w, all));
    }
    for w in &c.what {
        println!("              {DIM}{}{DIM:#}", cut(w, all));
    }
    for f in &c.flags {
        println!("              {YELLOW}! {}{YELLOW:#}", plain(f));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Nothing new, removed or changed (signed updates aside, unless --strict).
    NoChanges,
    Changed,
    /// There was no baseline: this snapshot became it.
    BaselineSaved,
    /// There was no baseline although BootWatch had run here before: it was deleted or
    /// moved. This snapshot became the baseline, and that is worth an alert.
    BaselineMissing,
}

impl Verdict {
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Changed | Verdict::BaselineMissing => 1,
            _ => 0,
        }
    }
}

pub fn verdict(d: &Diff, strict: bool) -> Verdict {
    let n = if strict {
        d.changes.len()
    } else {
        d.important()
    };
    if n == 0 {
        Verdict::NoChanges
    } else {
        Verdict::Changed
    }
}

/// One line for all the entries that only a newer BootWatch can see.
fn first_look_line(d: &Diff) -> bool {
    let n = d.changes.iter().filter(|c| c.is_first_look()).count();
    if n > 0 {
        println!(
            "    {DIM}+ {} of the system itself, in places the baseline did not look at (--all lists them){DIM:#}",
            plural(n, "entry", "entries")
        );
    }
    n > 0
}

pub fn changes(d: &Diff, strict: bool, all: bool) {
    println!(
        "  {BOLD}Since the baseline of {}{BOLD:#}",
        when(&d.baseline_at)
    );
    for n in &d.notes {
        println!("  {YELLOW}note:{YELLOW:#} {}", plain(n));
    }
    let updates: Vec<&Change> = d
        .changes
        .iter()
        .filter(|c| c.change == ChangeKind::Updated)
        .collect();
    let mut any = false;
    for c in d
        .changes
        .iter()
        .filter(|c| c.change != ChangeKind::Updated || strict || all)
        .filter(|c| all || !c.is_first_look())
    {
        print_change(c, all);
        any = true;
    }
    any |= !all && first_look_line(d);
    if !updates.is_empty() && !strict && !all {
        println!(
            "    {DIM}~ {} updated {} (--all lists them){DIM:#}",
            plural(updates.len(), "file was", "files were"),
            if updates.iter().all(|c| c.entry.packaged) {
                "by the package it came with"
            } else {
                "and still signed by the same publisher"
            }
        );
        any = true;
    }
    if !any {
        println!("    {DIM}nothing new, removed or changed{DIM:#}");
    }
    println!();
    let v = verdict(d, strict);
    let unchecked = d.count(ChangeKind::Unchecked);
    let parts = format!(
        "{} new, {} changed, {} removed{}",
        d.count(ChangeKind::New),
        d.count(ChangeKind::Changed)
            + if strict {
                d.count(ChangeKind::Updated)
            } else {
                0
            },
        d.count(ChangeKind::Removed),
        if unchecked > 0 {
            format!(", {unchecked} could not be checked")
        } else {
            String::new()
        }
    );
    match v {
        Verdict::NoChanges => println!(
            "  {GREEN}[OK] NO CHANGES{GREEN:#}  nothing starts now that did not start at the baseline"
        ),
        _ => {
            println!("  {RED}[!!] CHANGED{RED:#}  {parts}");
            println!("  {DIM}Check each one. If they are all expected: bootwatch accept{DIM:#}");
        }
    }
}

pub fn baseline_saved(s: &Snapshot, v: Verdict) {
    if v == Verdict::BaselineMissing {
        println!(
            "  {RED}[!!] BASELINE MISSING{RED:#}  BootWatch ran here before, but the baseline is gone (deleted or moved)."
        );
        println!(
            "  {DIM}What starts now ({}) was saved as a new baseline: review the list above with `bootwatch list`.{DIM:#}",
            plural(s.entries.len(), "entry", "entries")
        );
        return;
    }
    println!(
        "  {GREEN}[OK] BASELINE SAVED{GREEN:#}  {} recorded. From now on BootWatch shows what changes.",
        plural(s.entries.len(), "entry", "entries")
    );
}

/// The changes `accept` is about to accept, listed in full.
pub fn accepting(d: &Diff) {
    println!(
        "  {BOLD}Changes since the baseline of {}{BOLD:#}",
        when(&d.baseline_at)
    );
    if d.changes.is_empty() {
        println!("    {DIM}nothing new, removed or changed{DIM:#}");
    }
    for c in d.changes.iter().filter(|c| !c.is_first_look()) {
        print_change(c, false);
    }
    first_look_line(d);
    println!();
}

// ---------------------------------------------------------------- JSON and Markdown

#[derive(Serialize)]
pub struct Listed<'a> {
    #[serde(flatten)]
    pub entry: &'a Entry,
    /// The MITRE ATT&CK technique that describes the place.
    pub technique: &'static str,
    pub flags: Vec<String>,
}

pub fn listed(s: &Snapshot) -> Vec<Listed<'_>> {
    s.entries
        .iter()
        .map(|e| Listed {
            entry: e,
            technique: e.kind.technique(),
            flags: assess::flags(e),
        })
        .collect()
}

#[derive(Serialize)]
pub struct CheckJson<'a> {
    pub tool: &'static str,
    pub version: &'static str,
    pub verdict: Verdict,
    pub system: String,
    pub checked_at: &'a str,
    pub baseline_at: Option<&'a str>,
    pub entries: usize,
    pub changes: Vec<Change>,
    pub notes: Vec<String>,
    pub flagged: Vec<Listed<'a>>,
    pub gaps: &'a [String],
}

pub fn check_json<'a>(s: &'a Snapshot, d: Option<&'a Diff>, v: Verdict) -> CheckJson<'a> {
    CheckJson {
        tool: "bootwatch",
        version: env!("CARGO_PKG_VERSION"),
        verdict: v,
        system: system_line(s),
        checked_at: &s.collected_at,
        baseline_at: d.map(|d| d.baseline_at.as_str()),
        entries: s.entries.len(),
        changes: d.map(|d| d.changes.clone()).unwrap_or_default(),
        notes: d.map(|d| d.notes.clone()).unwrap_or_default(),
        flagged: listed(s)
            .into_iter()
            .filter(|l| !l.flags.is_empty())
            .collect(),
        gaps: &s.gaps,
    }
}

fn md_escape(s: &str) -> String {
    plain(s).replace('|', "\\|").replace('`', "'")
}

fn md_entry(out: &mut String, e: &Entry, flags: &[String], what: &[String]) {
    let e = &printable(e);
    let (_, sig) = signature_text(e);
    let _ = writeln!(
        out,
        "- **{}** ({}), {}",
        md_escape(&e.name),
        e.kind.label(),
        sig
    );
    let _ = writeln!(out, "  - runs: `{}`", md_escape(&e.command));
    if let Some(w) = where_line(e) {
        let _ = writeln!(out, "  - where: {}", md_escape(&w));
    }
    let _ = writeln!(out, "  - technique: {}", e.kind.technique());
    if let Some(h) = e.file.as_ref().and_then(|f| f.sha256.as_deref()) {
        let _ = writeln!(out, "  - sha256: `{h}`");
    }
    for w in what {
        let _ = writeln!(out, "  - {}", md_escape(w));
    }
    for f in flags {
        let _ = writeln!(out, "  - **flag:** {}", md_escape(f));
    }
}

pub fn markdown(s: &Snapshot, d: Option<&Diff>, v: Verdict) -> String {
    let mut out = String::new();
    let title = match v {
        Verdict::NoChanges => "No changes",
        Verdict::Changed => "Changed",
        Verdict::BaselineSaved => "Baseline saved",
        Verdict::BaselineMissing => "Baseline was missing",
    };
    let _ = writeln!(out, "# BootWatch report: {title}\n");
    let _ = writeln!(out, "| | |\n|---|---|");
    let _ = writeln!(out, "| System | {} |", system_line(s));
    let _ = writeln!(out, "| Checked | {} |", when(&s.collected_at));
    if let Some(d) = d {
        let _ = writeln!(out, "| Baseline | {} |", when(&d.baseline_at));
    }
    let _ = writeln!(out, "| Entries | {} |", s.entries.len());
    let _ = writeln!(out, "| BootWatch | {} |\n", env!("CARGO_PKG_VERSION"));
    if let Some(d) = d {
        let _ = writeln!(out, "## Changes since the baseline\n");
        for n in &d.notes {
            let _ = writeln!(out, "> Note: {n}\n");
        }
        if d.changes.is_empty() {
            let _ = writeln!(out, "Nothing new, removed or changed.\n");
        }
        for (k, heading) in [
            (ChangeKind::New, "New"),
            (ChangeKind::Changed, "Changed"),
            (ChangeKind::Removed, "Removed"),
            (ChangeKind::Unchecked, "Not seen, could not be checked"),
            (ChangeKind::Updated, "Updated, same signer"),
        ] {
            let list: Vec<&Change> = d.changes.iter().filter(|c| c.change == k).collect();
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(out, "### {heading} ({})\n", list.len());
            for c in list {
                md_entry(&mut out, &c.entry, &c.flags, &c.what);
            }
            out.push('\n');
        }
    }
    let flagged: Vec<Listed> = listed(s)
        .into_iter()
        .filter(|l| !l.flags.is_empty())
        .collect();
    let _ = writeln!(out, "## Worth a look ({})\n", flagged.len());
    if flagged.is_empty() {
        let _ = writeln!(out, "Nothing stood out.\n");
    } else {
        let _ = writeln!(
            out,
            "A flag is a reason to check an entry, not proof of harm.\n"
        );
        for l in &flagged {
            md_entry(&mut out, l.entry, &l.flags, &[]);
        }
        out.push('\n');
    }
    let _ = writeln!(out, "## Counts\n\n| Kind | Entries |\n|---|---|");
    for (k, n) in counts(s) {
        let _ = writeln!(out, "| {} | {n} |", k.label());
    }
    out.push('\n');
    if !s.gaps.is_empty() {
        let _ = writeln!(out, "## Could not be read ({})\n", s.gaps.len());
        for g in &s.gaps {
            let _ = writeln!(out, "- {}", md_escape(g));
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "---\nMade by BootWatch, read-only. https://github.com/Brutus1066/bootwatch"
    );
    out
}
