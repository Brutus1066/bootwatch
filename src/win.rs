//! What starts automatically on Windows. Read-only: registry keys are opened for reading,
//! scheduled tasks are listed through the Task Scheduler's own interface, and nothing is
//! started, changed or deleted.

use crate::cmdline::{self, Env};
use crate::model::{Entry, Kind, Signature};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey,
    RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
};

mod places;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn from_wide(b: &[u16]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..end])
}

// ---------------------------------------------------------------- registry

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    Lm,
    Cu,
}

impl Hive {
    fn handle(self) -> HKEY {
        match self {
            Hive::Lm => HKEY_LOCAL_MACHINE,
            Hive::Cu => HKEY_CURRENT_USER,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Hive::Lm => "HKLM",
            Hive::Cu => "HKCU",
        }
    }
}

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

pub enum Value {
    Str(String),
    Multi(Vec<String>),
    Dword(u32),
    Bin(Vec<u8>),
    Other,
}

impl Value {
    fn text(&self) -> Option<String> {
        match self {
            Value::Str(s) => Some(s.clone()),
            Value::Multi(v) => Some(v.join(" ")),
            _ => None,
        }
    }
}

fn decode(kind: u32, data: &[u8]) -> Value {
    let words = || -> Vec<u16> {
        data.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect()
    };
    match kind {
        1 | 2 => Value::Str(from_wide(&words())),
        7 => Value::Multi(
            words()
                .split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(String::from_utf16_lossy)
                .collect(),
        ),
        4 if data.len() >= 4 => {
            Value::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }
        3 => Value::Bin(data.to_vec()),
        _ => Value::Other,
    }
}

enum Opened {
    Key(Key),
    Missing,
    Failed(String),
}

fn open_under(parent: HKEY, path: &str) -> Opened {
    let mut h: HKEY = null_mut();
    let r = unsafe {
        RegOpenKeyExW(
            parent,
            wide(path).as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut h,
        )
    };
    match r {
        ERROR_SUCCESS => Opened::Key(Key(h)),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Opened::Missing,
        ERROR_ACCESS_DENIED => {
            Opened::Failed("access denied (run as administrator to read it)".into())
        }
        e => Opened::Failed(format!("Windows error {e}")),
    }
}

impl Key {
    fn sizes(&self) -> (u32, u32, u32) {
        let (mut sub, mut val_name, mut val) = (0u32, 0u32, 0u32);
        unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                null_mut(),
                &mut sub,
                null_mut(),
                null_mut(),
                &mut val_name,
                &mut val,
                null_mut(),
                null_mut(),
            );
        }
        (sub, val_name, val)
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let (max, _, _) = self.sizes();
        let mut buf = vec![0u16; max as usize + 2];
        for i in 0.. {
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            match r {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&buf[..len as usize])),
                ERROR_MORE_DATA => {
                    buf.resize(buf.len() * 2 + 256, 0);
                    // try the same index again
                    let mut len = buf.len() as u32;
                    let r = unsafe {
                        RegEnumKeyExW(
                            self.0,
                            i,
                            buf.as_mut_ptr(),
                            &mut len,
                            null(),
                            null_mut(),
                            null_mut(),
                            null_mut(),
                        )
                    };
                    if r == ERROR_SUCCESS {
                        out.push(String::from_utf16_lossy(&buf[..len as usize]));
                    }
                }
                _ => break,
            }
        }
        out
    }

    pub fn values(&self) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        let (_, max_name, max_data) = self.sizes();
        let mut name = vec![0u16; max_name as usize + 2];
        let mut data = vec![0u8; max_data as usize + 4];
        let mut i = 0;
        let mut retries = 0;
        loop {
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut kind = 0u32;
            let r = unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    name.as_mut_ptr(),
                    &mut nlen,
                    null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut dlen,
                )
            };
            match r {
                ERROR_SUCCESS => {
                    out.push((
                        String::from_utf16_lossy(&name[..nlen as usize]),
                        decode(kind, &data[..dlen as usize]),
                    ));
                    i += 1;
                    retries = 0;
                }
                ERROR_MORE_DATA if retries < 4 => {
                    name.resize(name.len() * 2 + 256, 0);
                    data.resize((dlen as usize).max(data.len() * 2), 0);
                    retries += 1;
                }
                _ => break,
            }
        }
        out
    }

    pub fn get(&self, value: &str) -> Option<Value> {
        let name = wide(value);
        let mut size = 0u32;
        let mut kind = 0u32;
        let r = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null(),
                &mut kind,
                null_mut(),
                &mut size,
            )
        };
        if r != ERROR_SUCCESS {
            return None;
        }
        let mut data = vec![0u8; size as usize + 4];
        let mut size = data.len() as u32;
        let r = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut size,
            )
        };
        (r == ERROR_SUCCESS).then(|| decode(kind, &data[..size as usize]))
    }

    fn text(&self, value: &str) -> Option<String> {
        self.get(value).and_then(|v| v.text())
    }

    fn dword(&self, value: &str) -> Option<u32> {
        match self.get(value)? {
            Value::Dword(d) => Some(d),
            _ => None,
        }
    }

    fn sub(&self, path: &str) -> Option<Key> {
        match open_under(self.0, path) {
            Opened::Key(k) => Some(k),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------- system helpers

pub fn expand(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let src = wide(s);
    let mut buf = vec![0u16; 512];
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    loop {
        let n =
            unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) }
                as usize;
        if n == 0 {
            return s.to_string();
        }
        if n <= buf.len() {
            return from_wide(&buf);
        }
        buf.resize(n, 0);
    }
}

pub fn windir() -> String {
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
    let mut buf = [0u16; 260];
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize > buf.len() {
        return std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    }
    from_wide(&buf)
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut e as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

// ---------------------------------------------------------------- signatures

fn path_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn trust_reason(code: i32) -> String {
    let text = match code as u32 {
        0x8009_6010 => "the file was changed after it was signed",
        0x800B_0109 => "signed with a certificate Windows does not trust",
        0x800B_0101 => "the signing certificate has expired",
        0x800B_010C => "the signing certificate was revoked",
        0x800B_0111 => "the signer is explicitly distrusted on this computer",
        0x800B_010A => "the certificate chain could not be built",
        0x8009_2026 => "blocked by this computer's security settings",
        0x800B_0110 => "the certificate is not valid for code signing",
        _ => "",
    };
    if text.is_empty() {
        format!("Windows says 0x{:08X}", code as u32)
    } else {
        text.to_string()
    }
}

unsafe fn signer_name(state: HANDLE) -> String {
    use windows_sys::Win32::Security::Cryptography::CertGetNameStringW;
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    };
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return "unknown signer".into();
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return "unknown signer".into();
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return "unknown signer".into();
        }
        let n = CertGetNameStringW(cert, 4, 0, null(), null_mut(), 0);
        let mut buf = vec![0u16; n.max(1) as usize];
        CertGetNameStringW(cert, 4, 0, null(), buf.as_mut_ptr(), n);
        let name = from_wide(&buf);
        if name.is_empty() {
            "unknown signer".into()
        } else {
            name
        }
    }
}

/// Runs WinVerifyTrust on prepared data: `(result, signer if valid)`.
unsafe fn verify(
    data: &mut windows_sys::Win32::Security::WinTrust::WINTRUST_DATA,
) -> (i32, Option<String>) {
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WinVerifyTrust,
    };
    unsafe {
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let r = WinVerifyTrust(null_mut(), &mut action, data as *mut _ as *mut _);
        let signer = (r == 0).then(|| signer_name(data.hWVTStateData));
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(null_mut(), &mut action, data as *mut _ as *mut _);
        (r, signer)
    }
}

fn trust_data() -> windows_sys::Win32::Security::WinTrust::WINTRUST_DATA {
    use windows_sys::Win32::Security::WinTrust::*;
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        // Never go online to check certificates: only what Windows already has.
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// Looks for the file's hash in the Windows catalogs (how most Windows files are signed).
fn catalog_signature(wpath: &[u16]) -> Option<Signature> {
    use windows_sys::Win32::Security::Cryptography::BCRYPT_SHA256_ALGORITHM;
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    use windows_sys::Win32::Security::WinTrust::*;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    unsafe {
        let file = CreateFileW(
            wpath.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut found = None;
        // Newer catalogs use SHA-256, older ones SHA-1 (the default when no name is given).
        for algorithm in [BCRYPT_SHA256_ALGORITHM, null()] {
            let mut admin: isize = 0;
            if CryptCATAdminAcquireContext2(&mut admin, null(), algorithm, null(), 0) == 0 {
                continue;
            }
            let mut size = 0u32;
            CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, null_mut(), 0);
            let mut hash = vec![0u8; size as usize];
            if size == 0
                || CryptCATAdminCalcHashFromFileHandle2(
                    admin,
                    file,
                    &mut size,
                    hash.as_mut_ptr(),
                    0,
                ) == 0
            {
                CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, null_mut());
            if cat != 0 {
                let mut info = CATALOG_INFO {
                    cbStruct: size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                    let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                    let tag = wide(&tag);
                    let mut ci = WINTRUST_CATALOG_INFO {
                        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                        pcwszMemberTag: tag.as_ptr(),
                        pcwszMemberFilePath: wpath.as_ptr(),
                        hMemberFile: file,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: size,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let mut data = trust_data();
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.Anonymous.pCatalog = &mut ci;
                    let (r, signer) = verify(&mut data);
                    found = Some(match signer {
                        Some(by) if r == 0 => Signature::Signed { by, catalog: true },
                        _ => Signature::Invalid {
                            reason: trust_reason(r),
                        },
                    });
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
            CryptCATAdminReleaseContext(admin, 0);
            if found.is_some() {
                break;
            }
        }
        CloseHandle(file);
        found
    }
}

/// Who signed a file: its own Authenticode signature, or failing that a Windows catalog.
/// Offline only: certificate revocation is not checked online.
pub fn signature(path: &Path) -> Signature {
    use windows_sys::Win32::Security::WinTrust::*;
    let wpath = path_wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wpath.as_ptr(),
        ..Default::default()
    };
    let mut data = trust_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    let (r, signer) = unsafe { verify(&mut data) };
    match (r as u32, signer) {
        (0, Some(by)) => Signature::Signed { by, catalog: false },
        // No signature in the file (or a type that cannot hold one): try the catalogs.
        (0x800B_0100 | 0x800B_0003 | 0x800B_0001, _) => {
            catalog_signature(&wpath).unwrap_or(Signature::Unsigned)
        }
        _ => Signature::Invalid {
            reason: trust_reason(r),
        },
    }
}

/// The OriginalFilename from a program's version information, if it has one.
pub fn original_name(path: &Path) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let w = path_wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(w.as_ptr(), null_mut());
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let query = |sub: &str| -> Option<(*const u8, u32)> {
            let mut ptr: *mut core::ffi::c_void = null_mut();
            let mut len = 0u32;
            let q = wide(sub);
            let ok = VerQueryValueW(data.as_ptr().cast(), q.as_ptr(), &mut ptr, &mut len);
            (ok != 0 && !ptr.is_null() && len > 0).then_some((ptr as *const u8, len))
        };
        // Languages and code pages the file has strings for; then the usual English ones.
        let mut pairs: Vec<(u16, u16)> = Vec::new();
        if let Some((p, len)) = query(r"\VarFileInfo\Translation") {
            for i in 0..(len as usize / 4) {
                let lang = std::ptr::read_unaligned(p.add(i * 4) as *const u16);
                let cp = std::ptr::read_unaligned(p.add(i * 4 + 2) as *const u16);
                pairs.push((lang, cp));
            }
        }
        pairs.extend([(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]);
        for (lang, cp) in pairs {
            if let Some((p, len)) = query(&format!(
                r"\StringFileInfo\{lang:04x}{cp:04x}\OriginalFilename"
            )) {
                // len counts UTF-16 characters, including the closing zero.
                let chars = std::slice::from_raw_parts(p as *const u16, len as usize);
                let name = from_wide(chars).trim().to_string();
                // Windows reads these strings from the language file: "cmd.exe.mui".
                let name = match name.len().checked_sub(4) {
                    Some(n)
                        if name.is_char_boundary(n) && name[n..].eq_ignore_ascii_case(".mui") =>
                    {
                        name[..n].to_string()
                    }
                    _ => name,
                };
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------- collector

/// An entry and the file it runs, if one could be worked out.
pub type Found = (Entry, Option<String>);

struct Collector {
    windir: String,
    path: Vec<String>,
    found: Vec<Found>,
    gaps: Vec<String>,
}

/// What `collect` returns: the entries, the places that could not be read, and the kinds
/// those places belong to.
pub type Collected = (Vec<Found>, Vec<String>, Vec<Kind>);

const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
const POLICY_RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";
const APPROVED: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

impl Collector {
    fn open(&mut self, hive: Hive, path: &str) -> Option<Key> {
        match open_under(hive.handle(), path) {
            Opened::Key(k) => Some(k),
            Opened::Missing => None,
            Opened::Failed(why) => {
                self.gaps.push(format!(r"{}\{path}: {why}", hive.name()));
                None
            }
        }
    }

    /// A subkey; one that exists but cannot be read is recorded as a gap, not skipped.
    fn sub(&mut self, parent: &Key, name: &str, parent_path: &str) -> Option<Key> {
        match open_under(parent.0, name) {
            Opened::Key(k) => Some(k),
            Opened::Missing => None,
            Opened::Failed(why) => {
                self.gaps.push(format!(r"HKLM\{parent_path}\{name}: {why}"));
                None
            }
        }
    }

    fn target(&self, command: &str) -> Option<String> {
        let exists = |p: &str| Path::new(p).exists();
        let env = Env {
            expand: &expand,
            exists: &exists,
            windir: self.windir.clone(),
            path: self.path.clone(),
        };
        cmdline::target(command, &env)
    }

    fn push(
        &mut self,
        kind: Kind,
        location: String,
        name: String,
        command: String,
        detail: Option<String>,
    ) {
        let target = self.target(&command);
        self.push_with(kind, location, name, command, detail, target);
    }

    fn push_with(
        &mut self,
        kind: Kind,
        location: String,
        name: String,
        command: String,
        detail: Option<String>,
        target: Option<String>,
    ) {
        self.found.push((
            Entry {
                kind,
                location,
                name,
                command,
                detail,
                file: None,
                definition: None,
                packaged: false,
            },
            target,
        ));
    }

    /// Names Task Manager has turned off (StartupApproved: an odd first byte means off).
    fn turned_off(&mut self, hive: Hive, which: &str) -> Vec<String> {
        let Some(k) = self.open(hive, &format!(r"{APPROVED}\{which}")) else {
            return Vec::new();
        };
        k.values()
            .into_iter()
            .filter_map(|(n, v)| match v {
                Value::Bin(b) if b.first().is_some_and(|x| x & 1 == 1) => Some(n.to_lowercase()),
                _ => None,
            })
            .collect()
    }

    fn run_keys(&mut self) {
        let keys = [
            (Hive::Lm, RUN, Kind::Run, Some("Run")),
            (Hive::Lm, RUN_WOW, Kind::Run, Some("Run32")),
            (Hive::Cu, RUN, Kind::Run, Some("Run")),
            (Hive::Lm, RUN_ONCE, Kind::RunOnce, None),
            (Hive::Lm, RUN_ONCE_WOW, Kind::RunOnce, None),
            (Hive::Cu, RUN_ONCE, Kind::RunOnce, None),
            (Hive::Lm, POLICY_RUN, Kind::Run, None),
            (Hive::Cu, POLICY_RUN, Kind::Run, None),
        ];
        for (hive, path, kind, approved) in keys {
            let Some(k) = self.open(hive, path) else {
                continue;
            };
            let off = approved
                .map(|a| self.turned_off(hive, a))
                .unwrap_or_default();
            for (name, value) in k.values() {
                let Some(command) = value.text() else {
                    continue;
                };
                if command.trim().is_empty() {
                    continue;
                }
                let detail = off
                    .contains(&name.to_lowercase())
                    .then(|| "turned off in Task Manager".to_string());
                self.push(
                    kind,
                    format!(r"{}\{path}", hive.name()),
                    name,
                    command,
                    detail,
                );
            }
        }
    }

    fn startup_folders(&mut self) {
        let folders = [
            (
                std::env::var("APPDATA").ok(),
                r"Microsoft\Windows\Start Menu\Programs\Startup",
                Hive::Cu,
            ),
            (
                std::env::var("ProgramData").ok(),
                r"Microsoft\Windows\Start Menu\Programs\StartUp",
                Hive::Lm,
            ),
        ];
        for (base, rel, hive) in folders {
            let Some(base) = base else { continue };
            let off = self.turned_off(hive, "StartupFolder");
            self.startup_folder(Kind::StartupFolder, &Path::new(&base).join(rel), &off, None);
        }
    }

    /// Every file in a folder whose files are opened by themselves. `off`: the names (lower
    /// case) turned off in Task Manager.
    fn startup_folder(&mut self, kind: Kind, dir: &Path, off: &[String], note: Option<&str>) {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                self.gaps.push(format!("{}: {e}", dir.display()));
                return;
            }
        };
        let mut files: Vec<_> = rd.flatten().filter(|e| e.path().is_file()).collect();
        files.sort_by_key(|e| e.file_name());
        for f in files {
            let name = f.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = f.path();
            let off_detail = off
                .contains(&name.to_lowercase())
                .then_some("turned off in Task Manager");
            let is_link = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            let (command, target, detail) = if is_link {
                match shortcut(&path) {
                    Some((t, args)) if !t.is_empty() => {
                        let cmd = if args.is_empty() {
                            format!("\"{t}\"")
                        } else {
                            format!("\"{t}\" {args}")
                        };
                        (cmd, Some(t), Some("shortcut".to_string()))
                    }
                    _ => (
                        "(shortcut without a file target)".into(),
                        None,
                        Some("shortcut".into()),
                    ),
                }
            } else {
                let p = path.display().to_string();
                (format!("\"{p}\""), Some(p), None)
            };
            let detail = match (detail, off_detail) {
                (Some(d), Some(o)) => Some(format!("{d}; {o}")),
                (d, o) => d.or(o.map(String::from)),
            };
            let detail = match (note, detail) {
                (Some(n), Some(d)) => Some(format!("{n}; {d}")),
                (n, d) => d.or(n.map(String::from)),
            };
            self.push_with(
                kind,
                dir.display().to_string(),
                name,
                command,
                detail,
                target,
            );
        }
    }

    fn winlogon(&mut self) {
        let wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        let default_userinit = format!(r"{}\system32\userinit.exe", self.windir).to_lowercase();
        for hive in [Hive::Lm, Hive::Cu] {
            let Some(k) = self.open(hive, wl) else {
                continue;
            };
            for value in ["Shell", "Userinit", "Taskman", "AppSetup"] {
                let Some(text) = k.text(value) else { continue };
                if text.trim().is_empty() {
                    continue;
                }
                let normal = match value {
                    "Shell" => hive == Hive::Lm && text.trim().eq_ignore_ascii_case("explorer.exe"),
                    "Userinit" => {
                        hive == Hive::Lm
                            && expand(text.trim().trim_end_matches(',')).to_lowercase()
                                == default_userinit
                    }
                    _ => false,
                };
                // Userinit can list several programs separated by commas; the first is the main one.
                let first = text.split(',').next().unwrap_or(&text).to_string();
                let target = self.target(&first);
                let detail = Some(if normal {
                    "Windows default".to_string()
                } else {
                    "not the Windows default".to_string()
                });
                self.push_with(
                    Kind::Winlogon,
                    format!(r"{}\{wl}", hive.name()),
                    value.into(),
                    text,
                    detail,
                    target,
                );
            }
        }
        let sm = r"SYSTEM\CurrentControlSet\Control\Session Manager";
        if let Some(k) = self.open(Hive::Lm, sm) {
            let list = match k.get("BootExecute") {
                Some(Value::Multi(v)) => v,
                Some(Value::Str(s)) if !s.is_empty() => vec![s],
                _ => Vec::new(),
            };
            for (i, item) in list.iter().enumerate() {
                // `autocheck autochk *`, with switches on some editions (`/q /v` on Server).
                let words: Vec<String> = item.split_whitespace().map(str::to_lowercase).collect();
                let normal = words.len() >= 3
                    && words[0] == "autocheck"
                    && words[1] == "autochk"
                    && words.last().is_some_and(|w| w == "*")
                    && words[2..words.len() - 1].iter().all(|w| w.starts_with('/'));
                // BootExecute programs live in System32 and are named without .exe.
                let prog = item
                    .split_whitespace()
                    .find(|w| !w.eq_ignore_ascii_case("autocheck"))
                    .unwrap_or("");
                let target =
                    (!prog.is_empty()).then(|| format!(r"{}\System32\{prog}.exe", self.windir));
                let detail = Some(if normal {
                    "Windows default".to_string()
                } else {
                    "not the Windows default".to_string()
                });
                let name = if i == 0 {
                    "BootExecute".to_string()
                } else {
                    format!("BootExecute #{}", i + 1)
                };
                self.push_with(
                    Kind::BootExecute,
                    format!(r"HKLM\{sm}"),
                    name,
                    item.clone(),
                    detail,
                    target,
                );
            }
        }
    }

    fn services(&mut self) {
        let base = r"SYSTEM\CurrentControlSet\Services";
        let Some(k) = self.open(Hive::Lm, base) else {
            return;
        };
        for name in k.subkeys() {
            let Some(s) = self.sub(&k, &name, base) else {
                continue;
            };
            let (Some(start), Some(kind)) = (s.dword("Start"), s.dword("Type")) else {
                continue;
            };
            // 0x80: an instance of a per-user service, renamed at every sign-in; its template is listed.
            if kind & 0x80 != 0 {
                continue;
            }
            if start < 4
                && let Some(Value::Bin(actions)) = s.get("FailureActions")
                && places::runs_on_failure(&actions)
                && let Some(cmd) = s.text("FailureCommand").filter(|c| !c.trim().is_empty())
            {
                self.push(
                    Kind::RecoveryCommand,
                    format!(r"HKLM\{base}"),
                    name.clone(),
                    cmd,
                    Some(format!("runs as SYSTEM when the service {name} fails")),
                );
            }
            // 0 boot, 1 system, 2 automatic. 3 is manual, unless a trigger starts it;
            // 4 is disabled.
            let triggers = match start {
                0..=2 => Vec::new(),
                3 => places::start_triggers(&s),
                _ => continue,
            };
            if start == 3 && triggers.is_empty() {
                continue;
            }
            let driver = kind & 0x0B != 0 && kind & 0x30 == 0;
            let image = s.text("ImagePath").filter(|i| !i.trim().is_empty());
            let image = match image {
                Some(i) => i,
                None if driver => format!(r"System32\drivers\{name}.sys"),
                None => continue,
            };
            let delayed = s.dword("DelayedAutostart") == Some(1);
            let when = match start {
                0 => "at boot".to_string(),
                1 => "during system start".to_string(),
                3 => triggers.join(", "),
                _ if delayed => "automatic, delayed".to_string(),
                _ => "automatic".to_string(),
            };
            let mut detail = format!("starts {when}");
            if !driver {
                let account = s.text("ObjectName").unwrap_or_else(|| "LocalSystem".into());
                detail.push_str(&format!("; runs as {account}"));
            }
            let dll = s
                .sub("Parameters")
                .and_then(|p| p.text("ServiceDll"))
                .or_else(|| s.text("ServiceDll"));
            let (command, target) = match dll {
                Some(dll) if !dll.trim().is_empty() => {
                    let t = self.target(&format!("\"{}\"", dll.trim()));
                    (format!("{image} (ServiceDll: {dll})"), t)
                }
                _ => {
                    let t = self.target(&image);
                    (image, t)
                }
            };
            let kind = match (start, driver) {
                (3, _) => Kind::TriggerService,
                (_, true) => Kind::Driver,
                _ => Kind::Service,
            };
            self.push_with(
                kind,
                format!(r"HKLM\{base}"),
                name,
                command,
                Some(detail),
                target,
            );
        }
    }

    fn ifeo(&mut self) {
        for base in [
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        ] {
            let Some(k) = self.open(Hive::Lm, base) else {
                continue;
            };
            for exe in k.subkeys() {
                let Some(s) = self.sub(&k, &exe, base) else {
                    continue;
                };
                if let Some(d) = s.text("Debugger").filter(|d| !d.trim().is_empty()) {
                    let detail = Some(format!("runs instead of {exe} whenever {exe} is started"));
                    self.push(Kind::Ifeo, format!(r"HKLM\{base}"), exe, d, detail);
                }
            }
        }
        let spe = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
        if let Some(k) = self.open(Hive::Lm, spe) {
            for exe in k.subkeys() {
                let Some(s) = self.sub(&k, &exe, spe) else {
                    continue;
                };
                if let Some(m) = s.text("MonitorProcess").filter(|m| !m.trim().is_empty()) {
                    let detail = Some(format!("runs whenever {exe} exits"));
                    self.push(Kind::Ifeo, format!(r"HKLM\{spe}"), exe, m, detail);
                }
            }
        }
    }

    fn appinit(&mut self) {
        for base in [
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        ] {
            let Some(k) = self.open(Hive::Lm, base) else {
                continue;
            };
            let Some(list) = k.text("AppInit_DLLs") else {
                continue;
            };
            let on = k.dword("LoadAppInit_DLLs") == Some(1);
            for dll in list
                .split([',', ' '])
                .map(str::trim)
                .filter(|d| !d.is_empty())
            {
                let detail = Some(if on {
                    "loaded into every program that uses user32.dll".to_string()
                } else {
                    "listed, but LoadAppInit_DLLs is off".to_string()
                });
                let target = self.target(&format!("\"{dll}\""));
                self.push_with(
                    Kind::AppInit,
                    format!(r"HKLM\{base}"),
                    dll.into(),
                    dll.into(),
                    detail,
                    target,
                );
            }
        }
    }

    fn active_setup(&mut self) {
        for base in [
            r"SOFTWARE\Microsoft\Active Setup\Installed Components",
            r"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components",
        ] {
            let Some(k) = self.open(Hive::Lm, base) else {
                continue;
            };
            for id in k.subkeys() {
                let Some(s) = self.sub(&k, &id, base) else {
                    continue;
                };
                let Some(stub) = s.text("StubPath").filter(|x| !x.trim().is_empty()) else {
                    continue;
                };
                if s.dword("IsInstalled") == Some(0) {
                    continue;
                }
                let label = s.text("").filter(|x| !x.is_empty());
                let detail = Some(match label {
                    Some(l) => format!("{l}; runs once for each user at sign-in"),
                    None => "runs once for each user at sign-in".into(),
                });
                // With a ShellComponent, StubPath holds arguments for that DLL.
                match s.text("ShellComponent").filter(|x| !x.trim().is_empty()) {
                    Some(dll) => {
                        let target = self.target(&format!("\"{}\"", dll.trim()));
                        let command = format!("{} {stub}", dll.trim());
                        self.push_with(
                            Kind::ActiveSetup,
                            format!(r"HKLM\{base}"),
                            id,
                            command,
                            detail,
                            target,
                        );
                    }
                    None => self.push(Kind::ActiveSetup, format!(r"HKLM\{base}"), id, stub, detail),
                }
            }
        }
    }

    fn lsa(&mut self) {
        for (base, values) in [
            (
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                &[
                    "Authentication Packages",
                    "Notification Packages",
                    "Security Packages",
                ][..],
            ),
            (
                r"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig",
                &["Security Packages"][..],
            ),
        ] {
            let Some(k) = self.open(Hive::Lm, base) else {
                continue;
            };
            for value in values {
                let items = match k.get(value) {
                    Some(Value::Multi(v)) => v,
                    Some(Value::Str(s)) => s.split_whitespace().map(String::from).collect(),
                    _ => continue,
                };
                for item in items
                    .iter()
                    .map(|i| i.trim().trim_matches('"'))
                    .filter(|i| !i.is_empty())
                {
                    let file = if item.to_ascii_lowercase().ends_with(".dll") {
                        item.to_string()
                    } else {
                        format!("{item}.dll")
                    };
                    let target = if file.contains('\\') {
                        file.clone()
                    } else {
                        format!(r"{}\System32\{file}", self.windir)
                    };
                    let detail = Some(format!("{value}: loaded into LSASS, which handles sign-in"));
                    self.push_with(
                        Kind::Lsa,
                        format!(r"HKLM\{base}"),
                        format!("{value}: {item}"),
                        item.to_string(),
                        detail,
                        Some(target),
                    );
                }
            }
        }
    }

    /// What a COM class runs: a DLL, a program, or a service.
    fn clsid_server(&self, clsid: &str, hives: &[Hive]) -> ComServer {
        for &hive in hives {
            let Opened::Key(k) =
                open_under(hive.handle(), &format!(r"SOFTWARE\Classes\CLSID\{clsid}"))
            else {
                continue;
            };
            if let Some(dll) = k
                .sub("InprocServer32")
                .and_then(|s| s.text(""))
                .filter(|d| !d.trim().is_empty())
            {
                return ComServer::File(dll);
            }
            if let Some(exe) = k
                .sub("LocalServer32")
                .and_then(|s| s.text(""))
                .filter(|d| !d.trim().is_empty())
            {
                return ComServer::File(exe);
            }
            if let Some(app) = k.text("AppID")
                && let Opened::Key(a) = open_under(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"SOFTWARE\Classes\AppID\{app}"),
                )
                && let Some(svc) = a.text("LocalService").filter(|x| !x.is_empty())
            {
                return ComServer::Service(svc);
            }
            return ComServer::Unknown;
        }
        ComServer::NotFound
    }

    fn tasks(&mut self) {
        let tasks = match list_tasks() {
            Ok(t) => t,
            Err(e) => {
                self.gaps.push(format!("scheduled tasks: {e}"));
                return;
            }
        };
        for t in tasks {
            match t {
                Err(e) => self.gaps.push(e),
                Ok(task) => self.task(task),
            }
        }
    }

    fn task(&mut self, t: RawTask) {
        let (folder, name) = match t.path.rsplit_once('\\') {
            Some(("", n)) => (r"\".to_string(), n.to_string()),
            Some((f, n)) => (f.to_string(), n.to_string()),
            None => (r"\".to_string(), t.path.clone()),
        };
        let parsed = parse_task(&t.xml);
        let mut detail = Vec::new();
        if !t.enabled {
            detail.push("disabled".to_string());
        }
        detail.push(if parsed.triggers.is_empty() {
            "no trigger (started by a program or by hand)".to_string()
        } else {
            parsed.triggers.join(", ")
        });
        if let Some(who) = &parsed.runs_as {
            detail.push(format!("runs as {who}"));
        }
        if parsed.highest {
            detail.push("with highest rights".into());
        }
        let detail = detail.join("; ");
        let location = format!("Task Scheduler {folder}");
        if parsed.actions.is_empty() {
            self.push_with(
                Kind::Task,
                location,
                name,
                "(no action)".into(),
                Some(detail),
                None,
            );
            return;
        }
        let many = parsed.actions.len() > 1;
        for (i, action) in parsed.actions.into_iter().enumerate() {
            let n = if many && i > 0 {
                format!("{name} #{}", i + 1)
            } else {
                name.clone()
            };
            let (command, target) = match action {
                Action::Exec { command, args } => {
                    let c = command.trim();
                    let quoted = if c.starts_with('"') || !c.contains(' ') {
                        c.to_string()
                    } else {
                        format!("\"{c}\"")
                    };
                    let line = if args.trim().is_empty() {
                        quoted
                    } else {
                        format!("{quoted} {}", args.trim())
                    };
                    let target = self.target(&line);
                    (line, target)
                }
                Action::Com { clsid, data: _ } => {
                    // The handler's data is left out: some tasks put a fresh id in it each time.
                    let (line, target) = match self.clsid_server(&clsid, &[Hive::Cu, Hive::Lm]) {
                        ComServer::File(f) => {
                            let t = if f.trim_start().starts_with('"') {
                                self.target(&f)
                            } else {
                                self.target(&format!("\"{}\"", f.trim()))
                            };
                            (format!("COM handler {clsid} ({})", f.trim()), t)
                        }
                        ComServer::Service(svc) => {
                            (format!("COM handler {clsid} (in the {svc} service)"), None)
                        }
                        ComServer::Unknown => (
                            format!("COM handler {clsid} (registered without a file)"),
                            None,
                        ),
                        ComServer::NotFound => (
                            format!("COM handler {clsid} (not registered in the registry)"),
                            None,
                        ),
                    };
                    (line, target)
                }
                Action::Other(kind) => (format!("({kind} action)"), None),
            };
            self.push_with(
                Kind::Task,
                location.clone(),
                n,
                command,
                Some(detail.clone()),
                target,
            );
        }
    }
}

impl Collector {
    fn wmi(&mut self) {
        let mut consumers = Vec::new();
        let mut filters = Vec::new();
        let mut bindings = Vec::new();
        for ns in WMI_NAMESPACES {
            match read_wmi(ns) {
                Ok((c, f, b)) => {
                    consumers.extend(c);
                    filters.extend(f);
                    bindings.extend(b);
                }
                Err(e) => self.gaps.push(format!("WMI subscriptions in {ns}: {e}")),
            }
        }
        let target = |cmd: &str| self.target(cmd);
        let found = crate::wmi::entries(&consumers, &filters, &bindings, &target);
        self.found.extend(found);
    }
}

enum ComServer {
    File(String),
    Service(String),
    Unknown,
    NotFound,
}

// ---------------------------------------------------------------- shortcuts and tasks (COM)

/// COM for this thread. Uninitialised only if this call initialised it (an earlier
/// initialisation in another mode is fine: the objects used work in both).
struct Com(bool);

impl Com {
    fn init() -> Com {
        use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        Com(hr.is_ok())
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            unsafe { windows::Win32::System::Com::CoUninitialize() };
        }
    }
}

/// The target and arguments of a .lnk file.
fn shortcut(path: &Path) -> Option<(String, String)> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{Interface, PCWSTR};
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let file: IPersistFile = link.cast().ok()?;
        let w = path_wide(path);
        file.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
        let mut target = vec![0u16; 1024];
        link.GetPath(&mut target, null_mut(), 0).ok()?;
        let mut args = vec![0u16; 4096];
        let _ = link.GetArguments(&mut args);
        Some((from_wide(&target), from_wide(&args)))
    }
}

struct RawTask {
    path: String,
    enabled: bool,
    xml: String,
}

/// Every scheduled task this user can see, hidden ones included.
fn list_tasks() -> Result<Vec<Result<RawTask, String>>, String> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::System::TaskScheduler::{
        ITaskFolder, ITaskService, TASK_ENUM_HIDDEN, TaskScheduler,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::BSTR;

    fn walk(folder: &ITaskFolder, out: &mut Vec<Result<RawTask, String>>, depth: usize) {
        let path = unsafe { folder.Path() }
            .map(|p| p.to_string())
            .unwrap_or_default();
        match unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) } {
            Ok(tasks) => {
                let n = unsafe { tasks.Count() }.unwrap_or(0);
                for i in 1..=n {
                    let item = unsafe { tasks.get_Item(&VARIANT::from(i)) };
                    out.push(
                        item.map_err(|e| format!("a task in {path}: {}", e.message()))
                            .and_then(|t| unsafe {
                                let tpath = t.Path().map(|p| p.to_string()).unwrap_or_default();
                                let enabled = t.Enabled().map(|b| b.0 != 0).unwrap_or(true);
                                let xml = t
                                    .Xml()
                                    .map_err(|e| format!("task {tpath}: {}", e.message()))?
                                    .to_string();
                                Ok(RawTask {
                                    path: tpath,
                                    enabled,
                                    xml,
                                })
                            }),
                    );
                }
            }
            Err(e) => out.push(Err(format!("tasks in {path}: {}", e.message()))),
        }
        if depth > 32 {
            return;
        }
        if let Ok(folders) = unsafe { folder.GetFolders(0) } {
            let n = unsafe { folders.Count() }.unwrap_or(0);
            for i in 1..=n {
                if let Ok(f) = unsafe { folders.get_Item(&VARIANT::from(i)) } {
                    walk(&f, out, depth + 1);
                }
            }
        }
    }

    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("Task Scheduler is not available: {}", e.message()))?;
        let none = VARIANT::default();
        service
            .Connect(&none, &none, &none, &none)
            .map_err(|e| format!("could not connect to Task Scheduler: {}", e.message()))?;
        let root = service
            .GetFolder(&BSTR::from(r"\"))
            .map_err(|e| e.message().to_string())?;
        let mut out = Vec::new();
        walk(&root, &mut out, 0);
        Ok(out)
    }
}

// ---------------------------------------------------------------- WMI

/// Where Windows keeps the standard consumer types. Others exist (309 namespaces on a test
/// PC, about a minute to read them all), but a consumer type must be registered in a
/// namespace before it can be used there.
const WMI_NAMESPACES: [&str; 2] = [r"root\subscription", r"root\default"];

/// How long to wait for WMI to hand over each object.
const WMI_TIMEOUT_MS: i32 = 15_000;
/// More objects than any real computer has: stop reading rather than run on.
const WMI_MAX_OBJECTS: usize = 5_000;

type WmiSets = (
    Vec<crate::wmi::Object>,
    Vec<crate::wmi::Object>,
    Vec<crate::wmi::Object>,
);

/// Consumers, filters and bindings in one namespace. SELECT queries only.
fn read_wmi(namespace: &str) -> Result<WmiSets, String> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Wmi::{
        IWbemLocator, IWbemServices, WBEM_FLAG_CONNECT_USE_MAX_WAIT, WbemLocator,
    };
    use windows::core::{BSTR, PCWSTR};
    unsafe {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("WMI is not available: {}", e.message()))?;
        let services: IWbemServices = locator
            .ConnectServer(
                &BSTR::from(namespace),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
                &BSTR::new(),
                None,
            )
            .map_err(|e| wmi_error(&e))?;
        // 10 = Windows authentication (RPC_C_AUTHN_WINNT), 0 = no authorization service.
        CoSetProxyBlanket(
            &services,
            10,
            0,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(|e| wmi_error(&e))?;
        let get = |class: &str| query_wmi(&services, namespace, class);
        Ok((
            get("__EventConsumer")?,
            get("__EventFilter")?,
            get("__FilterToConsumerBinding")?,
        ))
    }
}

fn wmi_error(e: &windows::core::Error) -> String {
    match e.code().0 as u32 {
        0x8004_1003 | 0x8007_0005 => "access denied (run as administrator to read it)".into(),
        0x8004_100E => "this namespace does not exist".into(),
        _ => {
            let m = e.message();
            let m = m.trim();
            if m.is_empty() {
                format!("WMI error 0x{:08X}", e.code().0 as u32)
            } else {
                format!("{m} (0x{:08X})", e.code().0 as u32)
            }
        }
    }
}

fn query_wmi(
    services: &windows::Win32::System::Wmi::IWbemServices,
    namespace: &str,
    class: &str,
) -> Result<Vec<crate::wmi::Object>, String> {
    use windows::Win32::System::Wmi::{
        IWbemClassObject, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_TIMEDOUT,
    };
    use windows::core::BSTR;
    let mut out = Vec::new();
    unsafe {
        let objects = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(format!("SELECT * FROM {class}")),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|e| format!("{class}: {}", wmi_error(&e)))?;
        loop {
            let mut one: [Option<IWbemClassObject>; 1] = [None];
            let mut returned = 0u32;
            let hr = objects.Next(WMI_TIMEOUT_MS, &mut one, &mut returned);
            if hr.0 == WBEM_S_TIMEDOUT.0 {
                return Err(format!(
                    "{class}: WMI did not answer within {} seconds",
                    WMI_TIMEOUT_MS / 1000
                ));
            }
            if hr.is_err() {
                return Err(format!(
                    "{class}: {}",
                    wmi_error(&windows::core::Error::from(hr))
                ));
            }
            let Some(obj) = one[0].take().filter(|_| returned == 1) else {
                break; // WBEM_S_FALSE: no more objects
            };
            if out.len() >= WMI_MAX_OBJECTS {
                return Err(format!("{class}: more than {WMI_MAX_OBJECTS} objects"));
            }
            out.push(wmi_object(&obj, namespace));
        }
    }
    Ok(out)
}

/// The properties BootWatch uses, and the full definition as MOF text.
fn wmi_object(
    obj: &windows::Win32::System::Wmi::IWbemClassObject,
    namespace: &str,
) -> crate::wmi::Object {
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{BSTR, PCWSTR};
    const PROPS: [&str; 17] = [
        "__CLASS",
        "__RELPATH",
        "Name",
        "CommandLineTemplate",
        "ExecutablePath",
        "ScriptingEngine",
        "ScriptFileName",
        "ScriptText",
        "Filename",
        "SourceName",
        "EventID",
        "ToLine",
        "SMTPServer",
        "Query",
        "EventNamespace",
        "Consumer",
        "Filter",
    ];
    let mut o = crate::wmi::Object {
        namespace: namespace.to_string(),
        ..Default::default()
    };
    for p in PROPS {
        let mut v = VARIANT::default();
        let w = wide(p);
        // A property this class does not have is an error: it is simply not there.
        if unsafe { obj.Get(PCWSTR(w.as_ptr()), 0, &mut v, None, None) }.is_ok()
            && !v.is_empty()
            && let Ok(text) = BSTR::try_from(&v)
        {
            o.props.insert(p.to_ascii_lowercase(), text.to_string());
        }
    }
    o.class = o.props.remove("__class").unwrap_or_default();
    o.path = o.props.remove("__relpath").unwrap_or_default();
    o.text = unsafe { obj.GetObjectText(0) }
        .map(|t| t.to_string())
        .unwrap_or_default();
    o
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Exec { command: String, args: String },
    Com { clsid: String, data: String },
    Other(String),
}

#[derive(Debug, Default, PartialEq)]
pub struct ParsedTask {
    pub actions: Vec<Action>,
    pub triggers: Vec<String>,
    pub runs_as: Option<String>,
    pub highest: bool,
}

fn account(id: &str) -> String {
    match id.to_ascii_uppercase().as_str() {
        "S-1-5-18" => "SYSTEM".into(),
        "S-1-5-19" => "LOCAL SERVICE".into(),
        "S-1-5-20" => "NETWORK SERVICE".into(),
        "S-1-5-32-544" => "Administrators".into(),
        "S-1-5-32-545" => "Users".into(),
        "S-1-5-4" => "INTERACTIVE".into(),
        "S-1-5-11" => "Authenticated Users".into(),
        _ => id.to_string(),
    }
}

/// Reads the parts of a task's XML definition that say what it runs, when, and as whom.
pub fn parse_task(xml: &str) -> ParsedTask {
    let mut out = ParsedTask::default();
    // The XML declares UTF-16 (true of the original bytes, not of this string).
    let body = match xml.trim_start().strip_prefix("<?xml") {
        Some(rest) => rest.split_once("?>").map_or(rest, |(_, b)| b),
        None => xml,
    };
    let Ok(doc) = roxmltree::Document::parse(body) else {
        out.actions
            .push(Action::Other("unreadable task definition".into()));
        return out;
    };
    let child_text = |n: roxmltree::Node, name: &str| -> String {
        n.children()
            .find(|c| c.tag_name().name() == name)
            .and_then(|c| c.text())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    for n in doc.descendants() {
        match n.tag_name().name() {
            "Actions" => {
                for a in n.children().filter(|c| c.is_element()) {
                    out.actions.push(match a.tag_name().name() {
                        "Exec" => Action::Exec {
                            command: child_text(a, "Command"),
                            args: child_text(a, "Arguments"),
                        },
                        "ComHandler" => Action::Com {
                            clsid: child_text(a, "ClassId"),
                            data: child_text(a, "Data"),
                        },
                        "SendEmail" => Action::Other("email".into()),
                        "ShowMessage" => Action::Other("message".into()),
                        other => Action::Other(other.to_string()),
                    });
                }
            }
            "Triggers" => {
                for t in n.children().filter(|c| c.is_element()) {
                    if child_text(t, "Enabled") == "false" {
                        continue;
                    }
                    let what = match t.tag_name().name() {
                        "BootTrigger" => "at startup",
                        "LogonTrigger" => "at sign-in",
                        "TimeTrigger" => "at a set time",
                        "CalendarTrigger" => "on a schedule",
                        "IdleTrigger" => "when idle",
                        "EventTrigger" => "on an event",
                        "RegistrationTrigger" => "when created or changed",
                        "SessionStateChangeTrigger" => "on session lock, unlock or connect",
                        "WnfStateChangeTrigger" => "on a system state change",
                        _ => "on another trigger",
                    };
                    if !out.triggers.iter().any(|x| x == what) {
                        out.triggers.push(what.to_string());
                    }
                }
            }
            "Principal" => {
                let user = child_text(n, "UserId");
                let group = child_text(n, "GroupId");
                let who = if !user.is_empty() { user } else { group };
                if !who.is_empty() {
                    out.runs_as = Some(account(&who));
                }
                out.highest = child_text(n, "RunLevel") == "HighestAvailable";
            }
            _ => {}
        }
    }
    out
}

/// The folders of the PATH as saved in the registry: the computer's, then this account's.
/// Not this process's own PATH, which can differ from one terminal to the next.
fn path_folders() -> Vec<String> {
    let saved = [
        (
            Hive::Lm,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
        (Hive::Cu, "Environment"),
    ];
    let mut out: Vec<String> = Vec::new();
    for (hive, key) in saved {
        let Opened::Key(k) = open_under(hive.handle(), key) else {
            continue;
        };
        for p in expand(&k.text("Path").unwrap_or_default()).split(';') {
            let p = p.trim().trim_matches('"');
            if p.contains(":\\") && !out.iter().any(|o| o.eq_ignore_ascii_case(p)) {
                out.push(p.to_string());
            }
        }
    }
    out
}

/// Collects every entry this user can read. Files are looked at afterwards, by the caller.
pub fn collect() -> Collected {
    let _com = Com::init();
    let mut c = Collector {
        windir: windir(),
        path: path_folders(),
        found: Vec::new(),
        gaps: Vec::new(),
    };
    let sections: [crate::model::Section<Collector>; 24] = [
        (Collector::run_keys, &[Kind::Run, Kind::RunOnce]),
        (Collector::startup_folders, &[Kind::StartupFolder]),
        (Collector::winlogon, &[Kind::Winlogon, Kind::BootExecute]),
        (
            Collector::services,
            &[
                Kind::Service,
                Kind::Driver,
                Kind::TriggerService,
                Kind::RecoveryCommand,
            ],
        ),
        (Collector::tasks, &[Kind::Task]),
        (Collector::ifeo, &[Kind::Ifeo]),
        (Collector::appinit, &[Kind::AppInit]),
        (Collector::active_setup, &[Kind::ActiveSetup]),
        (Collector::lsa, &[Kind::Lsa]),
        (Collector::wmi, &[Kind::WmiSubscription]),
        (Collector::logon_scripts, &[Kind::LogonScript]),
        (Collector::other_users, &[Kind::OtherUser]),
        (Collector::accessibility, &[Kind::Accessibility]),
        (Collector::sign_in_providers, &[Kind::SignInProvider]),
        (Collector::print, &[Kind::PrintMonitor]),
        (Collector::time_providers, &[Kind::TimeProvider]),
        (Collector::appcert, &[Kind::AppCert]),
        (Collector::netsh, &[Kind::NetshHelper]),
        (Collector::powershell_profiles, &[Kind::PowerShellProfile]),
        (Collector::command_autorun, &[Kind::CommandAutoRun]),
        (Collector::screensaver, &[Kind::Screensaver]),
        (Collector::file_types, &[Kind::FileType]),
        (Collector::com_overrides, &[Kind::ComOverride]),
        (Collector::office, &[Kind::Office]),
    ];
    let mut incomplete = Vec::new();
    for (section, kinds) in sections {
        let before = c.gaps.len();
        section(&mut c);
        if c.gaps.len() > before {
            incomplete.extend_from_slice(kinds);
        }
    }
    c.gaps.sort();
    c.gaps.dedup();
    (c.found, c.gaps, incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <CalendarTrigger><StartBoundary>2026-01-01T09:00:00</StartBoundary></CalendarTrigger>
    <BootTrigger><Enabled>false</Enabled></BootTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Actions Context="Author">
    <Exec><Command>C:\Program Files\App\up.exe</Command><Arguments>/check</Arguments></Exec>
    <ComHandler><ClassId>{0000-1111}</ClassId><Data>x</Data></ComHandler>
  </Actions>
</Task>"#;

    #[test]
    fn task_xml() {
        let t = parse_task(TASK);
        assert_eq!(
            t.actions,
            [
                Action::Exec {
                    command: r"C:\Program Files\App\up.exe".into(),
                    args: "/check".into()
                },
                Action::Com {
                    clsid: "{0000-1111}".into(),
                    data: "x".into()
                },
            ]
        );
        // the disabled boot trigger is left out
        assert_eq!(t.triggers, ["at sign-in", "on a schedule"]);
        assert_eq!(t.runs_as.as_deref(), Some("SYSTEM"));
        assert!(t.highest);
    }

    #[test]
    fn broken_task_xml_is_said_not_hidden() {
        let t = parse_task("<Task><Actions>");
        assert_eq!(
            t.actions,
            [Action::Other("unreadable task definition".into())]
        );
    }

    #[test]
    fn registry_values() {
        assert!(matches!(decode(4, &[1, 0, 0, 0]), Value::Dword(1)));
        let multi: Vec<u8> = "a\0bc\0\0"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert!(matches!(decode(7, &multi), Value::Multi(v) if v == ["a", "bc"]));
        let s: Vec<u8> = "x y\0"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert!(matches!(decode(1, &s), Value::Str(v) if v == "x y"));
    }

    #[test]
    fn signatures_on_real_files() {
        let windir = windir();
        // Windows' own files are signed through catalogs or embedded signatures.
        let notepad = Path::new(&windir).join(r"System32\notepad.exe");
        if notepad.exists() {
            assert!(
                matches!(signature(&notepad), Signature::Signed { .. }),
                "{:?}",
                signature(&notepad)
            );
        }
        let cmd = Path::new(&windir).join(r"System32\cmd.exe");
        assert!(
            matches!(signature(&cmd), Signature::Signed { ref by, .. } if by.starts_with("Microsoft")),
            "{:?}",
            signature(&cmd)
        );
        // A file nobody signed.
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake.exe");
        std::fs::write(&fake, b"MZ not a real program").unwrap();
        assert_eq!(signature(&fake), Signature::Unsigned);
    }

    #[test]
    fn original_names() {
        let cmd = Path::new(&windir()).join(r"System32\cmd.exe");
        assert_eq!(
            original_name(&cmd).map(|n| n.to_lowercase()).as_deref(),
            Some("cmd.exe")
        );
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake.exe");
        std::fs::write(&fake, b"MZ").unwrap();
        assert_eq!(original_name(&fake), None);
    }

    #[test]
    fn a_tampered_signed_file_is_invalid() {
        // Copy a file with an embedded signature and change one byte near the end.
        let windir = windir();
        let candidates = [
            r"System32\WindowsPowerShell\v1.0\powershell.exe",
            r"explorer.exe",
            r"System32\ntoskrnl.exe",
        ];
        let dir = tempfile::tempdir().unwrap();
        for c in candidates {
            let src = Path::new(&windir).join(c);
            let Ok(mut bytes) = std::fs::read(&src) else {
                continue;
            };
            let copy = dir.path().join("copy.exe");
            std::fs::write(&copy, &bytes).unwrap();
            if !matches!(signature(&copy), Signature::Signed { catalog: false, .. }) {
                continue; // catalog-signed: a copy elsewhere still matches the catalog
            }
            let i = bytes.len() / 3;
            bytes[i] ^= 0xFF;
            std::fs::write(&copy, &bytes).unwrap();
            assert!(
                matches!(
                    signature(&copy),
                    Signature::Invalid { .. } | Signature::Unsigned
                ),
                "{:?}",
                signature(&copy)
            );
            return;
        }
    }

    #[test]
    fn this_computer_has_entries() {
        let (found, _gaps, _) = collect();
        assert!(
            found.iter().any(|(e, _)| e.kind == Kind::Service),
            "no services found"
        );
        assert!(
            found.iter().any(|(e, _)| e.kind == Kind::Driver),
            "no drivers found"
        );
        assert!(
            found.iter().any(|(e, _)| e.kind == Kind::Task),
            "no tasks found"
        );
        assert!(
            found
                .iter()
                .any(|(e, _)| e.kind == Kind::Winlogon && e.name == "Shell")
        );
    }

    #[test]
    fn wmi_subscriptions_on_this_computer() {
        let _com = Com::init();
        // Every Windows since 7 has the Service Control Manager's own subscription.
        let (consumers, filters, bindings) = read_wmi(r"root\subscription").unwrap();
        assert!(!consumers.is_empty() && !filters.is_empty() && !bindings.is_empty());
        let e = crate::wmi::entries(&consumers, &filters, &bindings, &|_| None);
        let scm = e
            .iter()
            .find(|(e, _)| e.name == "SCM Event Log Consumer")
            .unwrap_or_else(|| panic!("{e:#?}"));
        assert!(
            scm.0
                .detail
                .as_deref()
                .unwrap()
                .ends_with("Windows default"),
            "{:?}",
            scm.0.detail
        );
        // The definition is the same when read twice.
        let (c2, f2, b2) = read_wmi(r"root\subscription").unwrap();
        let again = crate::wmi::entries(&c2, &f2, &b2, &|_| None);
        assert_eq!(
            e.iter().map(|(e, _)| &e.definition).collect::<Vec<_>>(),
            again.iter().map(|(e, _)| &e.definition).collect::<Vec<_>>()
        );
        assert!(read_wmi(r"root\no-such-namespace-bootwatch").is_err());
    }
}
