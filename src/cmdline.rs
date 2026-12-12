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
}

const RUNNABLE: [&str; 6] = [".exe", ".com", ".bat", ".cmd", ".dll", ".sys"];

fn ends_runnable(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    RUNNABLE.iter().any(|e| l.ends_with(e))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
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

/// A bare name like `explorer.exe` is looked for in System32 and the Windows folder.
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
    for dir in [format!(r"{}\System32", env.windir), env.windir.clone()] {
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
    for &i in &cuts {
        let cand = normalize(&s[..i], &env.windir);
        if ends_runnable(&cand) && (env.exists)(&cand) {
            return (s[..i].to_string(), s[i..].trim().to_string());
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

/// The file a command line runs, or `None` if it names no file.
pub fn target(command: &str, env: &Env) -> Option<String> {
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
        _ => Some(path),
    }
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
