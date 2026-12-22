//! WMI permanent event subscriptions: a consumer (what to do) bound to a filter (when). Windows
//! keeps them in its WMI store and runs them itself, as SYSTEM, with no file in a startup
//! folder and no registry value to see. This module turns the objects read from WMI into
//! entries; reading them is in `win.rs`, so this part is tested on every system.

use crate::model::{Entry, Kind};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// One WMI object as read: its namespace, class, relative path, the properties BootWatch
/// uses, and its full definition as WMI prints it (MOF text, every property included).
#[derive(Debug, Clone, Default)]
pub struct Object {
    pub namespace: String,
    pub class: String,
    /// `__RELPATH`, such as `CommandLineEventConsumer.Name="x"`.
    pub path: String,
    /// Property names in lower case.
    pub props: BTreeMap<String, String>,
    pub text: String,
}

impl Object {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.props
            .get(&name.to_ascii_lowercase())
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    fn key(&self) -> String {
        format!(
            "{}:{}",
            self.namespace.to_lowercase(),
            self.path.to_lowercase()
        )
    }
}

/// `\\.\root\subscription:X.Name="a"`, `root\subscription:X.Name="a"` or `X.Name="a"` (in
/// `namespace`) -> `root\subscription:x.name="a"`. The namespace ends at the first colon
/// before any quote: class names and namespaces cannot contain one, key values can.
pub fn reference_key(namespace: &str, reference: &str) -> String {
    let r = reference.trim();
    let head_end = r.find('"').unwrap_or(r.len());
    let (ns, rel) = match r[..head_end].find(':') {
        Some(i) => {
            let ns = &r[..i];
            // Drop the computer name: `\\.\root\x` or `\\NAME\root\x`.
            let ns = match ns.strip_prefix(r"\\") {
                Some(rest) => rest.split_once('\\').map_or(rest, |(_, n)| n),
                None => ns,
            };
            (ns.to_string(), &r[i + 1..])
        }
        None => (namespace.to_string(), r),
    };
    format!("{}:{}", ns.to_lowercase(), rel.to_lowercase())
}

/// Consumer types that run code.
pub fn runs_code(class: &str) -> bool {
    class.eq_ignore_ascii_case("CommandLineEventConsumer")
        || class.eq_ignore_ascii_case("ActiveScriptEventConsumer")
}

/// Consumer types Windows ships, which do not run code.
fn known_quiet(class: &str) -> bool {
    [
        "LogFileEventConsumer",
        "NTEventLogEventConsumer",
        "SMTPEventConsumer",
    ]
    .iter()
    .any(|c| class.eq_ignore_ascii_case(c))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn quoted(p: &str) -> String {
    let p = p.trim().trim_matches('"');
    format!("\"{p}\"")
}

/// The text before the detail's first `;`: the consumer's class.
pub fn class_of(e: &Entry) -> &str {
    e.detail
        .as_deref()
        .and_then(|d| d.split(';').next())
        .unwrap_or("")
}

pub const NOT_BOUND: &str = "not bound to a filter: does nothing now";
pub const UNKNOWN_TYPE: &str = "a consumer type BootWatch does not know";
pub const SCRIPT_IN_WMI: &str = "script stored in WMI";

/// Windows' own set: the Service Control Manager writes service events to the event log.
fn windows_default(c: &Object, filters: &[&Object]) -> bool {
    c.namespace.eq_ignore_ascii_case(r"root\subscription")
        && c.class.eq_ignore_ascii_case("NTEventLogEventConsumer")
        && c.get("Name") == Some("SCM Event Log Consumer")
        && c.get("SourceName") == Some("Service Control Manager")
        && filters.len() == 1
        && filters[0].get("Name") == Some("SCM Event Log Filter")
        && filters[0]
            .get("Query")
            .is_some_and(|q| q.eq_ignore_ascii_case("select * from MSFT_SCMEventLogEvent"))
}

/// One entry per consumer, with the filters bound to it. `target` finds the file a command
/// runs, as for every other entry.
pub fn entries(
    consumers: &[Object],
    filters: &[Object],
    bindings: &[Object],
    target: &dyn Fn(&str) -> Option<String>,
) -> Vec<(Entry, Option<String>)> {
    let filter_by_key: BTreeMap<String, &Object> = filters.iter().map(|f| (f.key(), f)).collect();
    let mut out = Vec::new();
    for c in consumers {
        let key = c.key();
        // Bindings pointing at this consumer, each with its filter (or the filter's path
        // when it could not be found).
        let mut bound: Vec<(&Object, Result<&Object, String>)> = bindings
            .iter()
            .filter(|b| {
                b.get("Consumer")
                    .is_some_and(|r| reference_key(&b.namespace, r) == key)
            })
            .map(|b| {
                let r = b.get("Filter").unwrap_or("");
                let fk = reference_key(&b.namespace, r);
                (b, filter_by_key.get(&fk).copied().ok_or(r.to_string()))
            })
            .collect();
        bound.sort_by_key(|(b, f)| match f {
            Ok(f) => f.key(),
            Err(r) => format!("~{}{}", r.to_lowercase(), b.key()),
        });

        let class = c.class.as_str();
        let (command, file) = if class.eq_ignore_ascii_case("CommandLineEventConsumer") {
            // With both set, Windows starts ExecutablePath with the template as its command line.
            match (c.get("CommandLineTemplate"), c.get("ExecutablePath")) {
                (Some(t), Some(x)) => (t.to_string(), target(&quoted(x))),
                (Some(t), None) => (t.to_string(), target(t)),
                (None, Some(x)) => (quoted(x), target(&quoted(x))),
                (None, None) => ("(no command)".to_string(), None),
            }
        } else if class.eq_ignore_ascii_case("ActiveScriptEventConsumer") {
            let engine = c.get("ScriptingEngine").unwrap_or("unknown engine");
            match (c.get("ScriptFileName"), c.props.get("scripttext")) {
                (Some(f), _) => (format!("{engine} script {}", quoted(f)), target(&quoted(f))),
                (None, Some(text)) if !text.trim().is_empty() => {
                    let h = hex(&Sha256::digest(text.as_bytes()));
                    (
                        format!(
                            "{engine} {SCRIPT_IN_WMI} ({} lines, sha256 {})",
                            text.lines().count(),
                            &h[..12]
                        ),
                        None,
                    )
                }
                _ => (format!("{engine} script (empty)"), None),
            }
        } else if class.eq_ignore_ascii_case("LogFileEventConsumer") {
            (
                format!("writes to {}", c.get("Filename").unwrap_or("(no file)")),
                None,
            )
        } else if class.eq_ignore_ascii_case("NTEventLogEventConsumer") {
            (
                format!(
                    "writes event {} from \"{}\" to the event log",
                    c.get("EventID").unwrap_or("?"),
                    c.get("SourceName").unwrap_or("?")
                ),
                None,
            )
        } else if class.eq_ignore_ascii_case("SMTPEventConsumer") {
            (
                format!(
                    "sends email to {} through {}",
                    c.get("ToLine").unwrap_or("?"),
                    c.get("SMTPServer").unwrap_or("?")
                ),
                None,
            )
        } else {
            (format!("({class})"), None)
        };

        let mut detail = vec![class.to_string()];
        if runs_code(class) {
            detail.push("runs as SYSTEM".into());
        } else if !known_quiet(class) {
            detail.push(UNKNOWN_TYPE.into());
        }
        if bound.is_empty() {
            detail.push(NOT_BOUND.into());
        }
        for (_, f) in &bound {
            detail.push(match f {
                Ok(f) => format!(
                    "when: {} (filter {})",
                    f.get("Query").unwrap_or("(no query)"),
                    f.get("Name").unwrap_or(&f.path)
                ),
                Err(r) => format!("when: a filter that could not be read ({r})"),
            });
        }
        let found: Vec<&Object> = bound
            .iter()
            .filter_map(|(_, f)| f.as_ref().ok().copied())
            .collect();
        if found.len() == bound.len() && windows_default(c, &found) {
            detail.push("Windows default".into());
        }

        // Everything that decides what happens: the consumer, each binding and each filter.
        let mut h = Sha256::new();
        h.update(c.text.as_bytes());
        for (b, f) in &bound {
            h.update(b"\0binding\0");
            h.update(b.text.as_bytes());
            h.update(b"\0filter\0");
            match f {
                Ok(f) => h.update(f.text.as_bytes()),
                Err(r) => h.update(format!("missing {r}").as_bytes()),
            }
        }

        out.push((
            Entry {
                kind: Kind::WmiSubscription,
                location: format!("WMI {}", c.namespace),
                name: c.get("Name").unwrap_or(&c.path).to_string(),
                command,
                detail: Some(detail.join("; ")),
                file: None,
                packaged: false,
                definition: Some(hex(&h.finalize())),
            },
            file,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(ns: &str, class: &str, path: &str, props: &[(&str, &str)]) -> Object {
        Object {
            namespace: ns.into(),
            class: class.into(),
            path: path.into(),
            props: props
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect(),
            text: format!("instance of {class} {props:?}"),
        }
    }

    const SUB: &str = r"root\subscription";

    fn scm() -> (Object, Object, Object) {
        let c = obj(
            SUB,
            "NTEventLogEventConsumer",
            r#"NTEventLogEventConsumer.Name="SCM Event Log Consumer""#,
            &[
                ("Name", "SCM Event Log Consumer"),
                ("SourceName", "Service Control Manager"),
                ("EventID", "0"),
            ],
        );
        let f = obj(
            SUB,
            "__EventFilter",
            r#"__EventFilter.Name="SCM Event Log Filter""#,
            &[
                ("Name", "SCM Event Log Filter"),
                ("Query", "select * from MSFT_SCMEventLogEvent"),
            ],
        );
        // As WMI gives it: references with and without the computer and namespace.
        let b = obj(
            SUB,
            "__FilterToConsumerBinding",
            "x",
            &[
                (
                    "Consumer",
                    r#"NTEventLogEventConsumer.Name="SCM Event Log Consumer""#,
                ),
                (
                    "Filter",
                    r#"\\.\root\subscription:__EventFilter.Name="SCM Event Log Filter""#,
                ),
            ],
        );
        (c, f, b)
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn references() {
        assert_eq!(
            reference_key(SUB, r#"X.Name="a:b""#),
            r#"root\subscription:x.name="a:b""#
        );
        assert_eq!(
            reference_key("root\\default", r#"\\PC1\ROOT\subscription:X.Name="a""#),
            r#"root\subscription:x.name="a""#
        );
        assert_eq!(
            reference_key("root\\default", r#"root\cimv2:X.Name="a""#),
            r#"root\cimv2:x.name="a""#
        );
    }

    #[test]
    fn windows_own_subscription() {
        let (c, f, b) = scm();
        let e = entries(&[c], &[f], &[b], &none);
        assert_eq!(e.len(), 1);
        let (e, file) = &e[0];
        assert_eq!(e.name, "SCM Event Log Consumer");
        assert_eq!(e.location, r"WMI root\subscription");
        assert_eq!(
            e.command,
            r#"writes event 0 from "Service Control Manager" to the event log"#
        );
        assert_eq!(
            e.detail.as_deref(),
            Some(
                "NTEventLogEventConsumer; when: select * from MSFT_SCMEventLogEvent (filter SCM Event Log Filter); Windows default"
            )
        );
        assert_eq!(file, &None);
    }

    #[test]
    fn a_look_alike_is_not_the_default() {
        let (c, mut f, b) = scm();
        f.props.insert(
            "query".into(),
            "select * from __InstanceCreationEvent".into(),
        );
        let e = entries(
            std::slice::from_ref(&c),
            &[f],
            std::slice::from_ref(&b),
            &none,
        );
        assert!(
            !e[0]
                .0
                .detail
                .as_deref()
                .unwrap()
                .contains("Windows default")
        );
        // the same consumer in another namespace
        let mut c2 = c;
        c2.namespace = "root\\default".into();
        let (_, f, _) = scm();
        let e = entries(&[c2], &[f], &[b], &none);
        assert!(e[0].0.detail.as_deref().unwrap().contains(NOT_BOUND));
    }

    #[test]
    fn command_line_consumers() {
        let c = obj(
            SUB,
            "CommandLineEventConsumer",
            r#"CommandLineEventConsumer.Name="Updater""#,
            &[
                ("Name", "Updater"),
                ("CommandLineTemplate", "powershell.exe -enc AAAA"),
            ],
        );
        let f = obj(
            SUB,
            "__EventFilter",
            r#"__EventFilter.Name="Every minute""#,
            &[
                ("Name", "Every minute"),
                ("Query", "SELECT * FROM __TimerEvent"),
            ],
        );
        let b = obj(
            SUB,
            "__FilterToConsumerBinding",
            "b",
            &[
                (
                    "Consumer",
                    r#"\\.\root\subscription:CommandLineEventConsumer.Name="Updater""#,
                ),
                ("Filter", r#"__EventFilter.Name="Every minute""#),
            ],
        );
        let seen = std::cell::RefCell::new(Vec::new());
        let t = |cmd: &str| {
            seen.borrow_mut().push(cmd.to_string());
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string())
        };
        let e = entries(
            std::slice::from_ref(&c),
            std::slice::from_ref(&f),
            std::slice::from_ref(&b),
            &t,
        );
        let (e, file) = &e[0];
        assert_eq!(e.command, "powershell.exe -enc AAAA");
        assert_eq!(seen.borrow()[0], "powershell.exe -enc AAAA");
        assert!(file.is_some());
        assert_eq!(
            e.detail.as_deref(),
            Some(
                "CommandLineEventConsumer; runs as SYSTEM; when: SELECT * FROM __TimerEvent (filter Every minute)"
            )
        );

        // ExecutablePath wins as the program; the template stays the command shown.
        let mut c2 = c.clone();
        c2.props
            .insert("executablepath".into(), r"C:\Tools\a b.exe".into());
        seen.borrow_mut().clear();
        let e2 = entries(
            &[c2],
            std::slice::from_ref(&f),
            std::slice::from_ref(&b),
            &t,
        );
        assert_eq!(e2[0].0.command, "powershell.exe -enc AAAA");
        assert_eq!(seen.borrow()[0], r#""C:\Tools\a b.exe""#);

        // Changing only the filter's query changes the detail and the definition.
        let mut f2 = f;
        f2.props.insert(
            "query".into(),
            "SELECT * FROM Win32_ProcessStartTrace".into(),
        );
        f2.text = "changed".into();
        let e3 = entries(&[c], &[f2], &[b], &none);
        assert_ne!(e3[0].0.definition, e.definition);
        assert_ne!(e3[0].0.detail, e.detail);
    }

    #[test]
    fn scripts_and_unbound_consumers() {
        let mut c = obj(
            r"root\default",
            "ActiveScriptEventConsumer",
            r#"ActiveScriptEventConsumer.Name="s""#,
            &[
                ("Name", "s"),
                ("ScriptingEngine", "VBScript"),
                (
                    "ScriptText",
                    "CreateObject(\"WScript.Shell\").Run \"calc\"\n' two",
                ),
            ],
        );
        let e = entries(std::slice::from_ref(&c), &[], &[], &none);
        let first = e[0].0.clone();
        assert!(
            first
                .command
                .starts_with("VBScript script stored in WMI (2 lines, sha256 ")
        );
        assert_eq!(
            first.detail.as_deref(),
            Some(
                "ActiveScriptEventConsumer; runs as SYSTEM; not bound to a filter: does nothing now"
            )
        );
        // Script text is not shown, but a change in it is seen.
        c.props.insert("scripttext".into(), "x".into());
        c.text.push('x');
        let e = entries(&[c], &[], &[], &none);
        assert_ne!(e[0].0.command, first.command);
        assert_ne!(e[0].0.definition, first.definition);
        assert!(!e[0].0.command.contains("calc"));
    }

    #[test]
    fn unknown_types_and_missing_filters() {
        let c = obj(
            SUB,
            "VendorEventConsumer",
            r#"VendorEventConsumer.Name="v""#,
            &[("Name", "v")],
        );
        let b = obj(
            SUB,
            "__FilterToConsumerBinding",
            "b",
            &[
                ("Consumer", r#"VendorEventConsumer.Name="v""#),
                ("Filter", r#"__EventFilter.Name="gone""#),
            ],
        );
        let e = entries(&[c], &[], &[b], &none);
        assert_eq!(e[0].0.command, "(VendorEventConsumer)");
        assert_eq!(
            e[0].0.detail.as_deref(),
            Some(
                r#"VendorEventConsumer; a consumer type BootWatch does not know; when: a filter that could not be read (__EventFilter.Name="gone")"#
            )
        );
        assert_eq!(class_of(&e[0].0), "VendorEventConsumer");
    }
}
