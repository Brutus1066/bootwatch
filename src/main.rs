use bootwatch::assess::{self, Diff};
use bootwatch::fileinfo::Cache;
use bootwatch::model::Snapshot;
use bootwatch::platform::{self, Scope};
use bootwatch::report::{self, Verdict};
use bootwatch::store::{self, Store};
use clap::{Args, Parser, Subcommand};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod menu;

/// What starts automatically on this computer, and what is new since last time? BootWatch
/// lists every startup entry with the file it runs, its SHA-256 and signer, saves a baseline
/// and shows what changed. Read-only: it never runs, changes or deletes anything.
#[derive(Parser)]
#[command(name = "bootwatch", version, after_help = EXIT_HELP, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    check: CheckArgs,
}

const EXIT_HELP: &str = "Exit codes: 0 no changes (or baseline saved), 1 changes, 2 error (nothing was compared).
Baselines are kept in %LOCALAPPDATA%\\bootwatch (or ~/.local/state/bootwatch); BOOTWATCH_DATA changes it.";

#[derive(Subcommand)]
enum Command {
    /// The interactive menu (also shown when run in a terminal with no arguments).
    Menu(ScopeArgs),
    /// Show what changed since the baseline (the default). The first run saves the baseline.
    Check(CheckArgs),
    /// List what starts automatically, with flags. Entries signed by Microsoft, or
    /// unchanged from an installed Debian or Ubuntu package, are hidden unless --all.
    List {
        #[command(flatten)]
        scope: ScopeArgs,
        /// Print JSON instead of a list.
        #[arg(long)]
        json: bool,
        /// Show everything, with hashes and file paths.
        #[arg(long)]
        all: bool,
    },
    /// Accept what starts now as the new baseline.
    Accept(ScopeArgs),
    /// Save a snapshot to a file, to compare later or on another computer with `diff`.
    Save {
        file: PathBuf,
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Compare two saved snapshot files.
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[command(flatten)]
        out: OutputArgs,
    },
    /// Show an example with a made-up computer, offline.
    Demo {
        #[command(flatten)]
        out: OutputArgs,
    },
}

#[derive(Args, Clone, Default)]
struct ScopeArgs {
    /// Check a Linux system's files under this folder (a mounted disk or container) instead
    /// of this computer.
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Where baselines are kept.
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// Use this baseline file instead of the usual one.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
}

#[derive(Args, Clone, Default)]
struct OutputArgs {
    /// Print JSON instead of a report.
    #[arg(long)]
    json: bool,
    /// List everything: every updated file, full commands, hashes.
    #[arg(long)]
    all: bool,
    /// Count files updated by the same signer as changes too (exit 1).
    #[arg(long)]
    strict: bool,
    /// Also write the report to a file: .md (Markdown) or .json.
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
}

#[derive(Args, Clone, Default)]
struct CheckArgs {
    #[command(flatten)]
    scope: ScopeArgs,
    #[command(flatten)]
    out: OutputArgs,
}

fn main() -> ExitCode {
    // The same codes as the other Kindware tools: 1 findings, 2 could not run.
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 2 } else { 0 });
        }
    };
    let bare = std::env::args_os().len() == 1
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    let result = match cli.command {
        None if bare => menu::run(ScopeArgs::default()),
        Some(Command::Menu(s)) => menu::run(s),
        None => check(cli.check),
        Some(Command::Check(c)) => check(c),
        Some(Command::List { scope, json, all }) => list(scope, json, all),
        Some(Command::Accept(s)) => accept(s),
        Some(Command::Save { file, scope }) => save(&file, scope),
        Some(Command::Diff { old, new, out }) => diff_files(&old, &new, out),
        Some(Command::Demo { out }) => demo(out),
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            anstream::eprintln!(
                "{}error:{} {e}",
                anstyle::AnsiColor::BrightRed.on_default().bold().render(),
                anstyle::Reset.render()
            );
            ExitCode::from(2)
        }
    }
}

fn scope_of(s: &ScopeArgs) -> Scope {
    match &s.root {
        Some(r) => Scope::Root(r.clone()),
        None => Scope::ThisComputer,
    }
}

fn store_of(s: &ScopeArgs) -> Result<Store, String> {
    let dir = match &s.data_dir {
        Some(d) => d.clone(),
        None => store::default_dir()?,
    };
    Ok(Store {
        dir,
        scope: scope_of(s),
    })
}

fn baseline_path(s: &ScopeArgs, st: &Store) -> PathBuf {
    s.baseline.clone().unwrap_or_else(|| st.baseline_path())
}

/// Takes a snapshot, showing progress on a terminal, and keeps it as the cache for next time.
fn take(s: &ScopeArgs, st: Option<&Store>) -> Result<Snapshot, String> {
    let last = st.and_then(|st| st.last());
    let mut cache = Cache::from_snapshot(last.as_ref());
    let tty = std::io::stderr().is_terminal();
    let progress = |done: usize, total: usize| {
        if tty && (done.is_multiple_of(25) || done == total) {
            anstream::eprint!("\r  Looking at files {done}/{total} ");
        }
    };
    let snap = platform::snapshot(&scope_of(s), &mut cache, &progress)?;
    if tty {
        anstream::eprint!("\r{:40}\r", "");
    }
    if let Some(st) = st
        && let Err(e) = st.save_last(&snap)
    {
        anstream::eprintln!("  note: {e}");
    }
    Ok(snap)
}

fn write_report(path: &Path, s: &Snapshot, d: Option<&Diff>, v: Verdict) -> Result<(), String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let text = match ext.as_deref() {
        Some("md") | Some("markdown") => report::markdown(s, d, v),
        Some("json") => {
            serde_json::to_string_pretty(&report::check_json(s, d, v)).map_err(|e| e.to_string())?
                + "\n"
        }
        _ => {
            return Err(format!(
                "--report needs a file ending in .md or .json, not {}",
                path.display()
            ));
        }
    };
    std::fs::write(path, text).map_err(|e| format!("could not write {}: {e}", path.display()))
}

fn check_report_name(out: &OutputArgs) -> Result<(), String> {
    if let Some(p) = &out.report {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if !matches!(ext.as_deref(), Some("md" | "markdown" | "json")) {
            return Err(format!(
                "--report needs a file ending in .md or .json, not {}",
                p.display()
            ));
        }
    }
    Ok(())
}

/// Shows the result of a comparison, or of a first run (`d` is None), and returns the exit code.
fn show(
    s: &Snapshot,
    d: Option<&Diff>,
    out: &OutputArgs,
    subtitle: &str,
    missing: bool,
) -> Result<i32, String> {
    let v = match d {
        Some(d) => report::verdict(d, out.strict),
        None if missing => Verdict::BaselineMissing,
        None => Verdict::BaselineSaved,
    };
    if out.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report::check_json(s, d, v)).map_err(|e| e.to_string())?
        );
    } else {
        report::banner(subtitle);
        report::summary(s, out.all);
        report::flagged(s, d, out.all);
        match d {
            Some(d) => report::changes(d, out.strict, out.all),
            None => report::baseline_saved(s, v),
        }
    }
    let mut code = v.exit_code();
    if let Some(p) = &out.report {
        match write_report(p, s, d, v) {
            Ok(()) if !out.json => {
                let shown = std::path::absolute(p).unwrap_or_else(|_| p.clone());
                anstream::println!("  Report saved to {}", shown.display());
            }
            Ok(()) => {}
            // The report was asked for and is not there: that must not look like a normal run.
            Err(e) => {
                anstream::eprintln!("error: {e}");
                code = 2;
            }
        }
    }
    if !out.json {
        println!();
    }
    Ok(code)
}

fn check(c: CheckArgs) -> Result<i32, String> {
    check_report_name(&c.out)?;
    let st = store_of(&c.scope)?;
    let path = baseline_path(&c.scope, &st);
    let baseline = store::read_optional(&path)?;
    // The usual baseline was saved before but is gone: it was removed.
    let custom = c.scope.baseline.is_some();
    let ran_before = !custom && st.marker_path().exists();
    let snap = take(&c.scope, Some(&st))?;
    let subtitle = "what starts automatically, and what changed";
    match baseline {
        Some(b) => {
            let d = assess::diff(&b, &snap);
            show(&snap, Some(&d), &c.out, subtitle, false)
        }
        None => {
            store::write_atomic(&path, &snap)?;
            if !custom {
                st.mark();
            }
            show(&snap, None, &c.out, subtitle, ran_before)
        }
    }
}

fn list(s: ScopeArgs, json: bool, all: bool) -> Result<i32, String> {
    let st = store_of(&s).ok();
    let snap = take(&s, st.as_ref())?;
    if json {
        #[derive(serde::Serialize)]
        struct Out<'a> {
            tool: &'static str,
            version: &'static str,
            os: &'a str,
            scope: &'a str,
            collected_at: &'a str,
            elevated: bool,
            entries: Vec<report::Listed<'a>>,
            gaps: &'a [String],
        }
        let out = Out {
            tool: "bootwatch",
            version: env!("CARGO_PKG_VERSION"),
            os: &snap.os,
            scope: &snap.scope,
            collected_at: &snap.collected_at,
            elevated: snap.elevated,
            entries: report::listed(&snap),
            gaps: &snap.gaps,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    report::banner("what starts automatically");
    report::summary(&snap, all);
    report::list(&snap, all);
    Ok(0)
}

/// Takes a snapshot, lists what changed since the baseline, and, if `confirm` agrees,
/// saves exactly that snapshot (not a new one) as the baseline.
fn accept_with(s: ScopeArgs, confirm: &dyn Fn() -> Option<bool>) -> Result<i32, String> {
    let st = store_of(&s)?;
    let path = baseline_path(&s, &st);
    let old = match store::read_optional(&path) {
        Ok(o) => o,
        Err(e) => {
            println!("  note: the old baseline cannot be read ({e}); it will be replaced");
            None
        }
    };
    let snap = take(&s, Some(&st))?;
    let d = old.as_ref().map(|o| assess::diff(o, &snap));
    match &d {
        Some(d) => report::accepting(d),
        None => println!(
            "  No baseline yet: all {} entries will be recorded.",
            snap.entries.len()
        ),
    }
    match confirm() {
        None => return Ok(0),
        Some(false) => {
            println!("  Not accepted.");
            return Ok(0);
        }
        Some(true) => {}
    }
    // Entries that could not be checked this time are kept: they may still be there, and
    // the next check that can read them compares them properly.
    let mut snap = snap;
    let kept = d
        .as_ref()
        .map_or(0, |d| assess::keep_unchecked(&mut snap, d));
    store::write_atomic(&path, &snap)?;
    if s.baseline.is_none() {
        st.mark();
    }
    if kept > 0 {
        println!(
            "  Kept {} that could not be checked this time.",
            if kept == 1 {
                "1 entry".to_string()
            } else {
                format!("{kept} entries")
            }
        );
    }
    match d {
        Some(d) => println!(
            "  Baseline updated: {} entries, {} changes accepted.",
            snap.entries.len(),
            d.changes.len() - kept
        ),
        None => println!("  Baseline saved: {} entries.", snap.entries.len()),
    }
    println!("  {}", path.display());
    Ok(0)
}

fn accept(s: ScopeArgs) -> Result<i32, String> {
    accept_with(s, &|| Some(true))
}

fn save(file: &Path, s: ScopeArgs) -> Result<i32, String> {
    // Replace a file only if it is an earlier snapshot, never anything else.
    if file.exists() && store::read(file).is_err() {
        return Err(format!(
            "{} exists and is not a BootWatch snapshot: not replacing it",
            file.display()
        ));
    }
    let st = store_of(&s).ok();
    let snap = take(&s, st.as_ref())?;
    store::write_atomic(file, &snap)?;
    println!(
        "  Saved {} entries to {}",
        snap.entries.len(),
        file.display()
    );
    Ok(0)
}

fn diff_files(old: &Path, new: &Path, out: OutputArgs) -> Result<i32, String> {
    check_report_name(&out)?;
    let a = store::read(old)?;
    let b = store::read(new)?;
    let d = assess::diff(&a, &b);
    show(&b, Some(&d), &out, "comparing two snapshots", false)
}

fn demo(out: OutputArgs) -> Result<i32, String> {
    check_report_name(&out)?;
    let (a, b) = bootwatch::demo::snapshots();
    let d = assess::diff(&a, &b);
    show(&b, Some(&d), &out, "demo with a made-up computer", false)
}
