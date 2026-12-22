//! Finds the file a Windows command line runs. Startup entries hold command lines, not
//! paths: `"C:\Program Files\App\app.exe" --tray`, `C:\Program Files\App\app.exe` without
//! quotes, `%windir%\system32\x.exe`, `\SystemRoot\System32\drivers\y.sys`,
//! `system32\drivers\z.sys`, `\??\C:\...` or `rundll32.exe some.dll,Entry`. For rundll32 and
//! regsvr32 the file that matters is the DLL they load, so that is the target.

/// What the parser needs from the system, so it can be tested anywhere.
pub struct Env<'a> {
    pub expand: &'a dyn Fn(&str) -> String,
    pub exists: &'a dyn Fn(&str) -> bool,
    /// Like C:\Windows.
    pub windir: String,
    /// The folders of the computer's PATH, after the Windows folders.
    pub path: Vec<String>,
}

const RUNNABLE: [&str; 6] = [".exe", ".com", ".bat", ".cmd", ".dll", ".sys"];

fn ends_runnable(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    RUNNABLE.iter().any(|e| l.ends_with(e))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    // `get` rather than slicing: the cut can fall inside a non-ASCII character.
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .and_then(|_| s.get(prefix.len()..))
}

/// Turns the special forms into ordinary paths.
pub fn normalize(s: &str, windir: &str) -> String {
    let s = s.trim();
    if let Some(rest) = strip_prefix_ci(s, r"\??\") {
        return rest.to_string();
    }
    if let Some(rest) = strip_prefix_ci(s, r"\SystemRoot\") {
        return format!(r"{windir}\{rest}");
    }
    if let Some(rest) = strip_prefix_ci(s, r"system32\") {
        return format!(r"{windir}\System32\{rest}");
    }
    if let Some(rest) = strip_prefix_ci(s, r"\Windows\") {
        return format!(r"{windir}\{rest}");
    }
    s.to_string()
}

/// Splits arguments the way most Windows programs do: spaces separate, quotes group.
pub fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// A bare name like `explorer.exe` is looked for in the Windows folders, then on the PATH.
fn locate(name: &str, env: &Env) -> Option<String> {
    let name = normalize(name, &env.windir);
    if name.contains('\\') || name.contains('/') {
        if (env.exists)(&name) {
            return Some(name);
        }
        let with_exe = format!("{name}.exe");
        if !ends_runnable(&name) && (env.exists)(&with_exe) {
            return Some(with_exe);
        }
        return Some(name); // keep it: a missing file is worth knowing about
    }
    let names = if ends_runnable(&name) {
        vec![name.clone()]
    } else {
        vec![name.clone(), format!("{name}.exe")]
    };
    // PowerShell has a folder of its own, which is on the PATH of every Windows.
    let dirs = [
        format!(r"{}\System32", env.windir),
        env.windir.clone(),
        format!(r"{}\System32\WindowsPowerShell\v1.0", env.windir),
    ];
    for dir in dirs.iter().chain(&env.path) {
        let dir = dir.trim_end_matches('\\');
        for n in &names {
            let p = format!(r"{dir}\{n}");
            if (env.exists)(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// The program part of a command line, and the rest.
fn program(s: &str, env: &Env) -> (String, String) {
    if let Some(rest) = s.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => (rest[..end].to_string(), rest[end + 1..].trim().to_string()),
            None => (rest.to_string(), String::new()),
        };
    }
    // Unquoted with spaces: Windows tries "C:\Program", then "C:\Program Files\App\app.exe"...
    let cuts: Vec<usize> = s
        .match_indices(char::is_whitespace)
        .map(|(i, _)| i)
        .chain([s.len()])
        .collect();
    // At each space Windows tries the text so far, adding ".exe" when it has no extension,
    // so `C:\Program.exe` runs before `C:\Program Files\...`. The same order here shows a
    // planted file instead of the one the entry meant.
    for &i in &cuts {
        let cand = normalize(&s[..i], &env.windir);
        if ends_runnable(&cand) && (env.exists)(&cand) {
            return (s[..i].to_string(), s[i..].trim().to_string());
        }
        let has_ext = cand
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|n| n.contains('.'));
        if !has_ext
            && (cand.contains('\\') || cand.contains('/'))
            && (env.exists)(&format!("{cand}.exe"))
        {
            return (format!("{}.exe", &s[..i]), s[i..].trim().to_string());
        }
    }
    // A bare first word that is a program in the Windows folders: `regsvr32 /s x.dll`.
    let first = cuts[0];
    let word = &s[..first];
    if !word.contains(['\\', '/']) && locate(word, env).is_some() {
        return (word.to_string(), s[first..].trim().to_string());
    }
    for &i in &cuts {
        if ends_runnable(&s[..i]) {
            return (s[..i].to_string(), s[i..].trim().to_string());
        }
    }
    (s[..first].to_string(), s[first..].trim().to_string())
}

fn file_name(p: &str) -> String {
    p.rsplit(['\\', '/'])
        .next()
        .unwrap_or(p)
        .to_ascii_lowercase()
}

/// `-File`, and the short forms PowerShell accepts for it.
fn is_file_switch(a: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let w = a.trim_start_matches(['-', '/']);
    w.len() < a.len() && !w.is_empty() && "file".starts_with(w)
}

/// The file a command line runs, or `None` if it names no file.
pub fn target(command: &str, env: &Env) -> Option<String> {
    target_in(command, env, 0)
}

/// `depth`: a command can start another one (`cmd /c`, `conhost`), which is followed.
fn target_in(command: &str, env: &Env, depth: usize) -> Option<String> {
    let s = (env.expand)(command.trim());
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (prog, rest) = program(s, env);
    let path = locate(&prog, env)?;
    let args = split_args(&rest);
    match file_name(&path).as_str() {
        "rundll32.exe" => {
            let dll = args
                .iter()
                .find(|a| !a.starts_with('/') && !a.starts_with('-'))?
                .split(',')
                .next()?
                .trim()
                .to_string();
            locate(&dll, env).or(Some(path))
        }
        "regsvr32.exe" => {
            let dll = args
                .iter()
                .rev()
                .find(|a| !a.starts_with('/') && !a.starts_with('-'))?;
            locate(dll, env).or(Some(path))
        }
        // Script hosts: the script is what matters, and editing it changes no command line.
        "powershell.exe" | "pwsh.exe" => {
            let after_file = args
                .iter()
                .position(|a| is_file_switch(a))
                .and_then(|i| args.get(i + 1));
            let script = after_file.or_else(|| {
                args.iter()
                    .find(|a| a.to_ascii_lowercase().ends_with(".ps1"))
            });
            Some(script.and_then(|s| script_path(s, env)).unwrap_or(path))
        }
        "wscript.exe" | "cscript.exe" => {
            let script = args.iter().find(|a| !a.starts_with('/'));
            Some(script.and_then(|s| script_path(s, env)).unwrap_or(path))
        }
        "mshta.exe" => {
            let script = args.first().filter(|a| {
                !a.contains("://")
                    && !a.to_ascii_lowercase().starts_with("javascript:")
                    && !a.to_ascii_lowercase().starts_with("vbscript:")
            });
            Some(script.and_then(|s| script_path(s, env)).unwrap_or(path))
        }
        "cmd.exe" => {
            let lower = rest.to_ascii_lowercase();
            let inner = ["/c", "/k", "/r"]
                .iter()
                .filter_map(|s| lower.find(s))
                .min()
                .and_then(|at| rest.get(at + 2..))
                .map(cmd_line)
                .filter(|_| depth < 3);
            // Only a file with a full path: `cmd /c echo` runs nothing else.
            Some(
                inner
                    .and_then(|line| target_in(&line, env, depth + 1))
                    .filter(|t| script_path(t, env).is_some() && (env.exists)(t) || is_batch(t))
                    .unwrap_or(path),
            )
        }
        // `conhost --headless program`: a known way to start something without a window.
        "conhost.exe" => {
            let at = args.iter().position(|a| !a.starts_with("--"));
            let inner = at.filter(|_| depth < 3).map(|i| {
                let quote = |a: &String| {
                    if a.contains(' ') {
                        format!("\"{a}\"")
                    } else {
                        a.clone()
                    }
                };
                args[i..].iter().map(quote).collect::<Vec<_>>().join(" ")
            });
            Some(
                inner
                    .and_then(|line| target_in(&line, env, depth + 1))
                    .unwrap_or(path),
            )
        }
        "python.exe" | "pythonw.exe" | "py.exe" | "pyw.exe" | "node.exe" | "perl.exe"
        | "ruby.exe" | "php.exe" => {
            // `-c code` and `-m module` name no file.
            let script = args
                .first()
                .filter(|a| !matches!(a.as_str(), "-c" | "-m" | "-e"))
                .and_then(|_| args.iter().find(|a| !a.starts_with('-')));
            Some(script.and_then(|s| script_path(s, env)).unwrap_or(path))
        }
        "java.exe" | "javaw.exe" => {
            let jar = args
                .iter()
                .position(|a| a == "-jar")
                .and_then(|i| args.get(i + 1));
            Some(jar.and_then(|s| script_path(s, env)).unwrap_or(path))
        }
        _ => Some(path),
    }
}

/// What `cmd /c` runs: without the outer quotes cmd takes off, `start`, `call` and `@`.
fn cmd_line(s: &str) -> String {
    let mut s = s.trim();
    // cmd removes the first and the last quote when there are more than two of them.
    if s.starts_with('"') && s.ends_with('"') && (s.matches('"').count() > 2 || !s.contains(":\\"))
    {
        s = s[1..s.len() - 1].trim();
    }
    s = s.trim_start_matches('@');
    loop {
        let before = s;
        for word in ["start ", "call "] {
            if let Some(rest) = strip_prefix_ci(s, word) {
                s = rest.trim_start();
                // start's window title and switches
                if let Some(t) = s.strip_prefix("\"\"") {
                    s = t.trim_start();
                }
                while s.starts_with('/') {
                    s = s.split_once(' ').map_or("", |(_, r)| r.trim_start());
                }
            }
        }
        if s == before {
            return s.to_string();
        }
    }
}

fn is_batch(t: &str) -> bool {
    let l = t.to_ascii_lowercase();
    (l.ends_with(".bat") || l.ends_with(".cmd")) && l.contains(":\\")
}

/// A script named on a command line, when it has a full path (a bare name depends on the
/// working folder, which a startup entry does not record).
fn script_path(s: &str, env: &Env) -> Option<String> {
    let s = normalize(s.trim_matches('"'), &env.windir);
    let full = s.len() > 2 && (s.as_bytes()[1] == b':' || s.starts_with("\\\\"));
    full.then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(files: &'static [&'static str]) -> impl Fn(&str) -> Option<String> {
        move |cmd: &str| {
            let exists = |p: &str| files.iter().any(|f| f.eq_ignore_ascii_case(p));
            let expand = |s: &str| {
                s.replace("%windir%", r"C:\Windows")
                    .replace("%ProgramFiles%", r"C:\Program Files")
            };
            target(
                cmd,
                &Env {
                    expand: &expand,
                    exists: &exists,
                    windir: r"C:\Windows".into(),
                    path: vec![r"C:\Tools\".into()],
                },
            )
        }
    }

    const FILES: &[&str] = &[
        r"C:\Program Files\App Dir\app.exe",
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\System32\rundll32.exe",
        r"C:\Windows\System32\regsvr32.exe",
        r"C:\Windows\System32\drivers\disk.sys",
        r"C:\Windows\explorer.exe",
        r"C:\Users\me\AppData\Roaming\evil.dll",
        r"C:\Tools\run me.cmd",
    ];

    #[test]
    fn quoted_unquoted_and_variables() {
        let t = with(FILES);
        assert_eq!(
            t(r#""C:\Program Files\App Dir\app.exe" --tray"#).unwrap(),
            r"C:\Program Files\App Dir\app.exe"
        );
        assert_eq!(
            t(r"C:\Program Files\App Dir\app.exe --tray").unwrap(),
            r"C:\Program Files\App Dir\app.exe"
        );
        assert_eq!(
            t(r"%ProgramFiles%\App Dir\app.exe").unwrap(),
            r"C:\Program Files\App Dir\app.exe"
        );
        assert_eq!(
            t(r"%windir%\system32\svchost.exe -k netsvcs -p").unwrap(),
            r"C:\Windows\system32\svchost.exe"
        );
        assert_eq!(
            t(r"C:\Tools\run me.cmd /quiet").unwrap(),
            r"C:\Tools\run me.cmd"
        );
    }

    #[test]
    fn service_and_driver_forms() {
        let t = with(FILES);
        assert_eq!(
            t(r"\SystemRoot\System32\drivers\disk.sys").unwrap(),
            r"C:\Windows\System32\drivers\disk.sys"
        );
        assert_eq!(
            t(r"System32\drivers\disk.sys").unwrap(),
            r"C:\Windows\System32\drivers\disk.sys"
        );
        assert_eq!(
            t(r"\??\C:\Windows\System32\drivers\disk.sys").unwrap(),
            r"C:\Windows\System32\drivers\disk.sys"
        );
    }

    #[test]
    fn bare_names_are_found_in_windows_folders() {
        let t = with(FILES);
        assert_eq!(t("explorer.exe").unwrap(), r"C:\Windows\explorer.exe");
        assert_eq!(t("svchost").unwrap(), r"C:\Windows\System32\svchost.exe");
        // not found anywhere: no target rather than a guess
        assert_eq!(t("nosuchprogram.exe"), None);
    }

    #[test]
    fn hosts_point_to_the_dll_they_load() {
        let t = with(FILES);
        assert_eq!(
            t(r#"rundll32.exe "C:\Users\me\AppData\Roaming\evil.dll",Start"#).unwrap(),
            r"C:\Users\me\AppData\Roaming\evil.dll"
        );
        assert_eq!(
            t(r"C:\Windows\System32\rundll32.exe C:\Users\me\AppData\Roaming\evil.dll,#1").unwrap(),
            r"C:\Users\me\AppData\Roaming\evil.dll"
        );
        assert_eq!(
            t(r"%windir%\system32\rundll32.exe /d C:\Users\me\AppData\Roaming\evil.dll,Run")
                .unwrap(),
            r"C:\Users\me\AppData\Roaming\evil.dll"
        );
        assert_eq!(
            t(r"regsvr32 /s /n /i:x C:\Users\me\AppData\Roaming\evil.dll").unwrap(),
            r"C:\Users\me\AppData\Roaming\evil.dll"
        );
    }

    #[test]
    fn non_ascii_paths_do_not_crash() {
        let t = with(&[r"C:\Users\Joé\x.exe", r"C:\Users\山田\y.exe"]);
        assert_eq!(t(r"C:\Users\Joé\x.exe -a").unwrap(), r"C:\Users\Joé\x.exe");
        assert_eq!(t(r"C:\Users\山田\y.exe").unwrap(), r"C:\Users\山田\y.exe");
        assert_eq!(normalize("é", r"C:\Windows"), "é");
        assert_eq!(normalize(r"\??\é", r"C:\Windows"), "é");
    }

    #[test]
    fn a_planted_program_on_an_unquoted_path_is_found() {
        // Windows would run C:\Program.exe for this unquoted path.
        let t = with(&[r"C:\Program Files\App Dir\app.exe", r"C:\Program.exe"]);
        assert_eq!(
            t(r"C:\Program Files\App Dir\app.exe -x").unwrap(),
            r"C:\Program.exe"
        );
        // quoted, it is not
        assert_eq!(
            t(r#""C:\Program Files\App Dir\app.exe" -x"#).unwrap(),
            r"C:\Program Files\App Dir\app.exe"
        );
    }

    #[test]
    fn script_hosts_point_to_the_script() {
        let t = with(&[
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\cmd.exe",
        ]);
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        assert_eq!(
            t(&format!(r#"{ps} -NoProfile -File "C:\Users\me\run.ps1""#)).unwrap(),
            r"C:\Users\me\run.ps1"
        );
        assert_eq!(
            t(&format!(r"{ps} -ep bypass C:\x\a.ps1")).unwrap(),
            r"C:\x\a.ps1"
        );
        // an inline command has no script file: the host is kept
        assert_eq!(t(&format!(r"{ps} -enc SQBFAFgA")).unwrap(), ps);
        assert_eq!(t(r"wscript.exe //B C:\x\s.vbs").unwrap(), r"C:\x\s.vbs");
        assert_eq!(t(r"cmd.exe /c C:\x\go.bat arg").unwrap(), r"C:\x\go.bat");
        assert_eq!(
            t(r"cmd.exe /c echo hi").unwrap(),
            r"C:\Windows\System32\cmd.exe"
        );
        // a bare script name depends on the working folder: the host is kept
        assert_eq!(
            t(r"wscript.exe s.vbs").unwrap(),
            r"C:\Windows\System32\wscript.exe"
        );
    }

    #[test]
    fn a_bare_powershell_is_followed_to_its_script() {
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let t = with(&[
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Tools\python.exe",
            r"C:\x\a b.ps1",
            r"C:\x\run.exe",
        ]);
        let script = r"C:\x\a b.ps1";
        for line in [
            r#"powershell.exe -NoProfile -WindowStyle Hidden -File "C:\x\a b.ps1""#,
            r#"powershell -NoP -fi "C:\x\a b.ps1""#,
            r#"conhost.exe --headless powershell.exe -File "C:\x\a b.ps1""#,
            r#"cmd.exe /c start "" /min powershell -File "C:\x\a b.ps1""#,
            r#"cmd /d /c "powershell -File "C:\x\a b.ps1"""#,
        ] {
            assert_eq!(t(line).as_deref(), Some(script), "{line}");
        }
        assert_eq!(t("powershell.exe -c Get-Date").unwrap(), ps);
        assert_eq!(t(r"cmd /c C:\x\run.exe").unwrap(), r"C:\x\run.exe");
        // a batch file that is gone is still worth knowing about
        assert_eq!(t(r"cmd /c C:\x\gone.bat").unwrap(), r"C:\x\gone.bat");
        // found on the PATH, and followed to its script
        assert_eq!(t(r"python.exe -u C:\x\job.py").unwrap(), r"C:\x\job.py");
        assert_eq!(t("python -m http.server").unwrap(), r"C:\Tools\python.exe");
    }

    #[test]
    fn missing_files_with_a_path_are_kept() {
        let t = with(FILES);
        assert_eq!(t(r#""C:\Gone\old.exe" -x"#).unwrap(), r"C:\Gone\old.exe");
        assert_eq!(t(""), None);
    }

    #[test]
    fn arguments() {
        assert_eq!(split_args(r#"a "b c" d"#), ["a", "b c", "d"]);
        assert_eq!(split_args(r#"  "" x "#), ["", "x"]);
    }
}
