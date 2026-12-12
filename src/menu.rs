//! The interactive menu: numbered choices, one line of input each. It needs no special
//! terminal support, so it works the same in PowerShell, cmd and any Linux shell.

use crate::{CheckArgs, OutputArgs, ScopeArgs, accept, check, demo, list};
use anstream::{print, println};
use anstyle::{AnsiColor, Style};
use bootwatch::report;
use std::io::{BufRead, Write};
use std::path::PathBuf;

const KEY: Style = AnsiColor::BrightCyan.on_default().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::BrightRed.on_default().bold();

#[derive(Clone, Copy)]
enum Choice {
    Check,
    List,
    ListAll,
    Accept,
    Report,
    Demo,
}

fn items() -> Vec<(Choice, &'static str)> {
    let mut v = Vec::new();
    if cfg!(any(windows, target_os = "linux")) {
        v.extend([
            (Choice::Check, "Check what changed since the baseline"),
            (
                Choice::List,
                "Show what starts automatically (not Microsoft's own)",
            ),
            (Choice::ListAll, "Show everything, with hashes"),
            (Choice::Accept, "Accept what starts now as the new baseline"),
            (Choice::Report, "Check and save a report file"),
        ]);
    }
    v.push((Choice::Demo, "Demo with a made-up computer (offline)"));
    v
}

/// One line from the user; `None` at end of input.
fn ask(prompt: &str) -> Option<String> {
    print!("  {KEY}{prompt}{KEY:#} ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

pub fn run(scope: ScopeArgs) -> Result<i32, String> {
    let items = items();
    report::banner("what starts automatically, and what changed");
    loop {
        for (i, (_, text)) in items.iter().enumerate() {
            println!("   {KEY}[{}]{KEY:#} {text}", i + 1);
        }
        println!("   {KEY}[q]{KEY:#} Quit");
        println!();
        let Some(answer) = ask("choose >") else { break };
        if answer.eq_ignore_ascii_case("q") {
            break;
        }
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| items.get(n.checked_sub(1)?));
        let Some(&(choice, _)) = picked else {
            println!("  {DIM}Type a number from the list, or q.{DIM:#}\n");
            continue;
        };
        let done = match choice {
            Choice::Check => check(CheckArgs {
                scope: scope.clone(),
                out: OutputArgs::default(),
            })
            .map(drop),
            Choice::List => list(scope.clone(), false, false).map(drop),
            Choice::ListAll => list(scope.clone(), false, true).map(drop),
            Choice::Accept => {
                println!(
                    "  {DIM}Only accept after checking every change: anything accepted is no longer shown.{DIM:#}"
                );
                match ask("type yes to accept >") {
                    None => break,
                    Some(a) if a.eq_ignore_ascii_case("yes") => accept(scope.clone()).map(drop),
                    Some(_) => {
                        println!("  Not accepted.");
                        Ok(())
                    }
                }
            }
            Choice::Report => {
                let day = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
                let name = format!("bootwatch-report-{day}.md");
                let path = std::path::absolute(&name).unwrap_or_else(|_| PathBuf::from(name));
                check(CheckArgs {
                    scope: scope.clone(),
                    out: OutputArgs {
                        report: Some(path),
                        ..Default::default()
                    },
                })
                .map(drop)
            }
            Choice::Demo => demo(OutputArgs::default()).map(drop),
        };
        if let Err(e) = done {
            println!("  {RED}error:{RED:#} {e}");
        }
        println!();
    }
    println!();
    Ok(0)
}
