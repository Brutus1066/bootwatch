//! The Windows places, on a made-up registry. Windows can point HKLM and HKCU of one process
//! at another key: here a temporary one that Windows itself never writes to disk. Nothing
//! of the real computer's startup settings is changed. One test, alone in its process,
//! because the redirection is for the whole process.
#![cfg(windows)]

use bootwatch::assess::flags;
use bootwatch::model::{Entry, Kind};
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Registry::*;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct Temp {
    name: String,
    machine: HKEY,
    user: HKEY,
}

fn create(parent: HKEY, path: &str) -> HKEY {
    let mut h: HKEY = null_mut();
    let r = unsafe {
        RegCreateKeyExW(
            parent,
            wide(path).as_ptr(),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS,
            null(),
            &mut h,
            null_mut(),
        )
    };
    assert_eq!(r, 0, "could not create {path}");
    h
}

impl Temp {
    fn new() -> Temp {
        let name = format!(r"Software\bootwatch-test-{}", std::process::id());
        let machine = create(HKEY_CURRENT_USER, &format!(r"{name}\machine"));
        let user = create(HKEY_CURRENT_USER, &format!(r"{name}\user"));
        Temp {
            name,
            machine,
            user,
        }
    }

    fn set(&self, hive: HKEY, path: &str, value: &str, kind: u32, data: &[u8]) {
        let k = create(hive, path);
        let r = unsafe {
            RegSetValueExW(
                k,
                wide(value).as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        assert_eq!(r, 0);
        unsafe { RegCloseKey(k) };
    }

    fn text(&self, hive: HKEY, path: &str, value: &str, data: &str) {
        let bytes: Vec<u8> = wide(data).iter().flat_map(|c| c.to_le_bytes()).collect();
        self.set(hive, path, value, REG_SZ, &bytes);
    }

    fn number(&self, hive: HKEY, path: &str, value: &str, n: u32) {
        self.set(hive, path, value, REG_DWORD, &n.to_le_bytes());
    }

    fn redirect(&self, on: bool) {
        for (hive, to) in [
            (HKEY_LOCAL_MACHINE, self.machine),
            (HKEY_CURRENT_USER, self.user),
        ] {
            let r = unsafe { RegOverridePredefKey(hive, if on { to } else { null_mut() }) };
            assert_eq!(r, 0);
        }
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        unsafe {
            RegOverridePredefKey(HKEY_LOCAL_MACHINE, null_mut());
            RegOverridePredefKey(HKEY_CURRENT_USER, null_mut());
            RegCloseKey(self.machine);
            RegCloseKey(self.user);
            RegDeleteTreeW(HKEY_CURRENT_USER, wide(&self.name).as_ptr());
        }
    }
}

#[test]
fn every_place_in_the_registry() {
    let t = Temp::new();
    let (lm, cu) = (t.machine, t.user);
    let ccs = r"SYSTEM\CurrentControlSet";
    let nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let win = r"SOFTWARE\Microsoft\Windows\CurrentVersion";

    // A manual service that a trigger starts, one that a trigger only stops, one without.
    for (name, action) in [("trig", 1), ("stops", 2)] {
        let k = format!(r"{ccs}\Services\{name}");
        t.number(lm, &k, "Start", 3);
        t.number(lm, &k, "Type", 0x10);
        t.text(lm, &k, "ImagePath", r"C:\x\trig.exe");
        t.number(lm, &format!(r"{k}\TriggerInfo\0"), "Action", action);
        t.number(lm, &format!(r"{k}\TriggerInfo\0"), "Type", 1);
    }
    let k = format!(r"{ccs}\Services\manual");
    t.number(lm, &k, "Start", 3);
    t.number(lm, &k, "Type", 0x10);
    t.text(lm, &k, "ImagePath", r"C:\x\manual.exe");
    // A command that runs when the service fails; one that is set but never used.
    for (name, action) in [("fails", 3u32), ("restarts", 1)] {
        let k = format!(r"{ccs}\Services\{name}");
        t.number(lm, &k, "Start", 2);
        t.number(lm, &k, "Type", 0x10);
        t.text(lm, &k, "ImagePath", r"C:\x\svc.exe");
        t.text(lm, &k, "FailureCommand", r"C:\x\recover.exe /now");
        let words = [0u32, 0, 0, 1, 20, action, 1000];
        let raw: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        t.set(lm, &k, "FailureActions", REG_BINARY, &raw);
    }

    t.text(
        cu,
        "Environment",
        "UserInitMprLogonScript",
        r"C:\x\logon.cmd",
    );
    let gp = format!(r"{win}\Group Policy\Scripts\Startup\0");
    t.text(lm, &gp, "FileSysPath", r"C:\pol\Machine");
    t.text(lm, &format!(r"{gp}\0"), "Script", "start.ps1");
    t.text(lm, &format!(r"{gp}\0"), "Parameters", "-q");

    // An account that is not signed in.
    t.text(
        lm,
        &format!(r"{nt}\ProfileList\S-1-5-21-1-2-3-99999"),
        "ProfileImagePath",
        r"C:\no-such-folder\Users\somebody",
    );
    t.text(
        lm,
        &format!(r"{nt}\Accessibility\ATs\reader"),
        "StartExe",
        r"C:\x\reader.exe",
    );

    let clsid = "{11111111-2222-3333-4444-555555555555}";
    t.text(
        lm,
        &format!(r"{win}\Authentication\Credential Providers\{clsid}"),
        "",
        "Odd Provider",
    );
    let class = format!(r"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32");
    t.text(lm, &class, "", r"C:\Windows\System32\cred.dll");
    t.text(cu, &class, "", r"C:\x\hijack.dll");
    // the same file in both is no override
    let same = r"SOFTWARE\Classes\CLSID\{21111111-2222-3333-4444-555555555555}\InprocServer32";
    t.text(lm, same, "", r"C:\x\Same.dll");
    t.text(cu, same, "", "\"C:\\x\\same.dll\"");
    t.text(
        lm,
        &format!(r"{ccs}\Control\NetworkProvider\Order"),
        "ProviderOrder",
        "spy,none",
    );
    t.text(
        lm,
        &format!(r"{ccs}\Services\spy\NetworkProvider"),
        "ProviderPath",
        r"C:\x\spy.dll",
    );
    t.text(
        lm,
        &format!(r"{ccs}\Control\Print\Monitors\Port"),
        "Driver",
        "port.dll",
    );
    let time = format!(r"{ccs}\Services\W32Time\TimeProviders\clock");
    t.text(lm, &time, "DllName", r"C:\x\clock.dll");
    t.number(lm, &time, "Enabled", 0);
    t.text(
        lm,
        &format!(r"{ccs}\Control\Session Manager\AppCertDlls"),
        "app",
        r"C:\x\appcert.dll",
    );
    t.text(lm, r"SOFTWARE\Microsoft\Netsh", "helper", r"C:\x\netsh.dll");
    t.text(
        cu,
        r"SOFTWARE\Microsoft\Command Processor",
        "AutoRun",
        r"C:\x\auto.cmd",
    );
    t.text(cu, r"Control Panel\Desktop", "SCRNSAVE.EXE", r"C:\x\s.scr");
    let open = r"SOFTWARE\Classes\exefile\shell\open\command";
    t.text(lm, open, "", "\"%1\" %*");
    t.text(cu, open, "", r#"C:\x\hook.exe "%1" %*"#);
    t.text(
        cu,
        r"SOFTWARE\Classes\ms-settings\shell\open\command",
        "",
        r"C:\x\bypass.exe",
    );
    t.text(
        cu,
        r"SOFTWARE\Microsoft\Office test\Special\Perf",
        "",
        r"C:\x\office.dll",
    );
    let addin = r"SOFTWARE\Microsoft\Office\Word\Addins\My.Addin";
    t.number(cu, addin, "LoadBehavior", 3);
    t.text(cu, addin, "Manifest", "file:///C:/x/my.vsto|vstolocal");

    t.redirect(true);
    let (found, gaps, incomplete) = bootwatch::win::collect();
    t.redirect(false);
    drop(t);

    let get = |kind: Kind, name: &str| -> (&Entry, &str) {
        let hits: Vec<_> = found
            .iter()
            .filter(|(e, _)| e.kind == kind && e.name.contains(name))
            .collect();
        assert_eq!(hits.len(), 1, "{kind:?} {name}: {hits:#?}");
        (&hits[0].0, hits[0].1.as_deref().unwrap_or("-"))
    };
    for (kind, name, file) in [
        (Kind::TriggerService, "trig", r"C:\x\trig.exe"),
        (Kind::RecoveryCommand, "fails", r"C:\x\recover.exe"),
        (
            Kind::LogonScript,
            "UserInitMprLogonScript",
            r"C:\x\logon.cmd",
        ),
        (
            Kind::LogonScript,
            "Startup script 0.0",
            r"C:\pol\Machine\Scripts\Startup\start.ps1",
        ),
        (Kind::Accessibility, "reader", r"C:\x\reader.exe"),
        (
            Kind::SignInProvider,
            "Odd Provider",
            r"C:\Windows\System32\cred.dll",
        ),
        (Kind::SignInProvider, "spy", r"C:\x\spy.dll"),
        (Kind::TimeProvider, "clock", r"C:\x\clock.dll"),
        (Kind::AppCert, "app", r"C:\x\appcert.dll"),
        (Kind::NetshHelper, "helper", r"C:\x\netsh.dll"),
        (Kind::CommandAutoRun, "AutoRun", r"C:\x\auto.cmd"),
        (Kind::Screensaver, "SCRNSAVE.EXE", r"C:\x\s.scr"),
        (Kind::FileType, "exefile open", r"C:\x\hook.exe"),
        (Kind::FileType, "ms-settings open", r"C:\x\bypass.exe"),
        (Kind::ComOverride, clsid, r"C:\x\hijack.dll"),
        (Kind::Office, "Office test", r"C:\x\office.dll"),
        (Kind::Office, "My.Addin", r"C:\x\my.vsto"),
    ] {
        assert_eq!(get(kind, name).1, file, "{kind:?} {name}");
    }
    let (port, file) = get(Kind::PrintMonitor, "Port");
    assert!(file.ends_with(r"\System32\port.dll"), "{port:?} {file}");

    let count = |k: Kind| found.iter().filter(|(e, _)| e.kind == k).count();
    assert_eq!(count(Kind::TriggerService), 1, "stop triggers do not count");
    assert_eq!(count(Kind::RecoveryCommand), 1, "a restart runs no program");
    assert_eq!(count(Kind::ComOverride), 1, "the same file is no override");
    assert_eq!(
        count(Kind::FileType),
        2,
        "the default handler is not listed"
    );

    let detail = |k, n| get(k, n).0.detail.clone().unwrap_or_default();
    assert!(detail(Kind::TriggerService, "trig").contains("when a device is connected"));
    assert!(detail(Kind::TimeProvider, "clock").contains("turned off"));
    for (kind, name) in [
        (Kind::AppCert, "app"),
        (Kind::FileType, "exefile open"),
        (Kind::ComOverride, clsid),
        (Kind::Office, "Office test"),
        (Kind::RecoveryCommand, "fails"),
    ] {
        assert!(
            !flags(get(kind, name).0).is_empty(),
            "{kind:?} is not flagged"
        );
    }

    assert!(
        gaps.iter().any(|g| g.contains("somebody: not signed in")),
        "{gaps:?}"
    );
    assert!(incomplete.contains(&Kind::OtherUser));
}
