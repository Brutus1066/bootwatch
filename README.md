# BootWatch

[![RepoShine 100/100](https://img.shields.io/badge/RepoShine-100%2F100-0b6e7a)](https://kindware.dev/reposhine/?repo=Brutus1066/bootwatch) [![crates.io](https://img.shields.io/crates/v/bootwatch)](https://crates.io/crates/bootwatch)

What starts automatically on this computer, and what is new since last time? BootWatch lists every program set to start by itself: Run keys, startup folders, services, drivers, scheduled tasks, WMI event subscriptions, Winlogon and the rarer hiding places on Windows, systemd, cron, udev, PAM, autostart and shell startup files on Linux: 29 kinds of place on Windows and 16 on Linux. For each one it finds the file that runs, its **SHA-256** and **whose it is**: who signed it on Windows, which package installed it on Debian and Ubuntu. It saves a baseline, and every later check shows exactly what is **new, changed or removed**, with a flag on anything that deserves a look. It never runs, changes or deletes anything.

![BootWatch showing a made-up computer with a new unsigned program in a temporary folder, a new WMI subscription that starts mshta with a web address, a scheduled task changed to run an encoded PowerShell command, and a sign-in screen tool replaced by a command prompt](https://raw.githubusercontent.com/Brutus1066/bootwatch/main/docs/screenshot.png)

Output of `bootwatch demo`, rendered as an image. The demo's computer and programs are made up.

## Install

Windows, in PowerShell (no administrator rights needed):

```
irm https://raw.githubusercontent.com/Brutus1066/bootwatch/main/install.ps1 | iex
```

Linux:

```
curl -fsSL https://raw.githubusercontent.com/Brutus1066/bootwatch/main/install.sh | sh
```

Or `cargo install bootwatch --locked`, or download a binary from the releases page: Windows x64, Linux x64 and arm64 (static), macOS Apple silicon and Intel. Each release has a `SHA256SUMS.txt` and build attestations (`gh attestation verify FILE -R Brutus1066/bootwatch`).

## Usage

After installing, `bootwatch` works from any PowerShell, Command Prompt or terminal window. Run it with nothing after it to get the menu. Or use the commands directly:

```
bootwatch check            # what changed since the baseline (the first run saves it)
bootwatch list             # what starts automatically, the system's own entries hidden
bootwatch list --all       # everything, with file paths and hashes
bootwatch accept           # accept what starts now as the new baseline
bootwatch save before.json # save a snapshot to a file
bootwatch diff before.json after.json
bootwatch demo             # example with a made-up computer, offline
```

| Option | |
|---|---|
| `--json` | print JSON instead of a report |
| `--all` | list everything: every updated file, full commands, hashes |
| `--strict` | also count files updated by the same signer as changes |
| `--report FILE` | also save the report: `.md` (Markdown) or `.json` |
| `--root DIR` | check a Linux system's files under a folder (a mounted disk, a container, a backup) instead of this computer |
| `--baseline FILE` | use this baseline file instead of the usual one |
| `--data-dir DIR` | where baselines are kept (also `BOOTWATCH_DATA`) |

Exit codes: `0` no changes (or the first baseline was saved), `1` changes, `2` it could not do what was asked. These are the same as the other Kindware tools; before 1.0 the last two were the other way round. A baseline that was deleted or moved also gives `1`, with "baseline missing", instead of being silently replaced.

`accept` lists every change it accepts before saving. In the menu it asks first, and saves exactly the state it showed you.

Run it from an administrator terminal on Windows, or with `sudo` on Linux, to see everything: as a normal user a few places cannot be read, and BootWatch lists them under "could not be read" rather than skipping them silently. An entry in the baseline that is not seen now, in a place that could not be read this time, is shown as `? UNREAD` (it may still be there), not as removed; it still counts as a change, and `accept` keeps it in the baseline. Use the same rights each time, because the baseline is compared with what the current rights can see.

Upgrading from 0.x: baselines still load. The first check shows what the old version did not look at as new, once: the system's own entries as one line with a count, anything else in full. Some entries show as changed because 1.0 now finds the script behind a command such as `powershell.exe -File x.ps1`. Check them, then `bootwatch accept`.

A weekly scheduled check: `bootwatch check --report C:\reports\bootwatch.md`. Exit code `1` means something new starts automatically.

## What it looks at

| Windows | Linux |
|---|---|
| Run and RunOnce keys (machine, 32-bit and user), policy Run keys, with Task Manager's on/off state | systemd units enabled in `.wants` and `.requires` folders (the administrator's and the ones packages ship, system and user), found by name in systemd's own order, with every drop-in, and the services that timers, sockets and paths start. Any change to a unit's files counts, not just `ExecStart` |
| Startup folders (user and all users), shortcuts resolved to their target | cron: `/etc/crontab`, `cron.d`, the hourly, daily, weekly and monthly folders, user crontabs |
| Services and drivers that start at boot, at system start or automatically, manual services that a trigger starts, with the DLL of shared-process services; commands that run when a service fails | Desktop autostart files (`/etc/xdg/autostart`, `~/.config/autostart`) |
| Scheduled tasks, hidden ones included: program actions and COM handlers, triggers, account | init.d scripts linked into runlevels 2, 3 and 5, `rc.local` |
| Winlogon Shell, Userinit, Taskman and AppSetup; BootExecute | `/etc/ld.so.preload` |
| Image File Execution Options debuggers and SilentProcessExit monitors | Shell startup files: `/etc/profile`, `profile.d`, bashrc, zshrc, fish, in every readable home folder (from `/home`, `/root` and `/etc/passwd`) |
| AppInit_DLLs, Active Setup, LSA authentication, notification and security packages | |
| WMI event subscriptions in `root\subscription` and `root\default`: each consumer (what runs) with the queries of the filters bound to it (when). Command-line and script consumers run as SYSTEM | Anacron, `at` jobs, systemd generators |
| Other accounts: Run keys, Winlogon shell and logon script of every account that is signed in, startup folder of every account that can be read | udev rules that run a program (`RUN`, `PROGRAM`, `IMPORT{program}`) |
| Logon scripts, and group policy startup, shutdown, logon and logoff scripts | Kernel modules loaded at boot, and `install` commands in `modprobe.d` |
| Sign-in: credential providers and filters, network providers, and the tools that can be opened at the sign-in screen (sticky keys, Narrator and the others) | PAM: every module the sign-in rules use, any change to those rules, and `pam_exec` commands |
| Libraries loaded into Windows services and tools: print monitors, providers and processors, time providers, AppCertDLLs, netsh helpers | Network scripts: NetworkManager and networkd dispatchers, `if-up.d` and friends, `up` lines, DHCP and PPP hooks |
| PowerShell profiles, Command Prompt AutoRun, screensaver | Login message scripts (`update-motd.d`) |
| Program file types and settings pages redirected to another program; COM classes that this account replaced; Office add-ins and startup folders | X session files, SSH `rc` files, `.zshenv`, `.bash_logout`, Plasma and fish folders |

`list --all`, `--json` and reports name the [MITRE ATT&CK](https://attack.mitre.org/) technique for each place, such as `T1546.008` for sign-in screen tools, to look up what it is.

## How it decides

1. **Find the file.** Startup entries hold command lines, not paths. BootWatch reads them the way Windows does: quoted and unquoted paths with spaces, `%windir%`-style variables, `\SystemRoot\` and `\??\` driver paths, bare names looked up in the Windows folders and then on the saved PATH, and for `rundll32` and `regsvr32` the DLL they load. For a script host (PowerShell `-File`, wscript, cscript, mshta, `cmd /c`, `conhost --headless`, Python, Node, Java `-jar`, and on Linux `python3 /opt/x.py` and the like) the script is the file, because editing a script changes no command line. An unquoted path with spaces is read the way Windows reads it, so a program planted at `C:\Program.exe` is the file it shows.
2. **Fingerprint it.** SHA-256 of the file. On Debian, Ubuntu and their relatives, the file is also compared with the package that installed it, from dpkg's own records, read directly. On Windows, its Authenticode signature is checked with Windows' own `WinVerifyTrust`, first in the file and then in the Windows catalogs (where most Windows files are signed). Certificates are checked against what Windows already has, without going online.
3. **Compare with the baseline.** An entry is new, removed or changed (its command, settings, file, contents or signer). For a WMI subscription, any change to the consumer, a binding or a filter counts; a script kept inside WMI is fingerprinted, not printed. A file that changed but is still validly signed by the same publisher, and is still the same program (the name in its version information did not change), is shown as **updated**. Updates do not count as changes unless you use `--strict`, so Windows and app updates do not raise an alarm every month, while a file swapped for a different program by the same publisher still does. On Debian and Ubuntu a new version of a file that is exactly what the same package installed is an update too. Some Windows tasks are renewed under a new name with a fresh GUID; GUIDs and long numbers in names are ignored when matching, but what the entry runs is still compared in full.
4. **Flag what deserves a look.** These are fixed rules, not guesses:
   - the file is missing, not signed, or its signature does not check out (scripts are hardly ever signed, so that is not flagged);
   - it is not the file its package installed;
   - a sign-in screen tool is really another program, even one signed by Microsoft (a command prompt in place of sticky keys);
   - this account replaced a COM class of Windows, or what happens when a program is opened;
   - it runs from a temporary or downloads folder, or a folder anyone can write to;
   - a service, driver or system task runs from inside a user's folder;
   - a machine-wide entry has an unquoted path with spaces;
   - the file could not be read or hashed;
   - a script host starts it (PowerShell, wscript, cscript, mshta), or it holds an encoded PowerShell command or a web address;
   - a command, or a line inside a script it runs, downloads and runs something, decodes hidden text and runs it, or opens a network connection from the shell;
   - it uses a hiding place that is rarely legitimate (IFEO debugger, AppInit or AppCert DLL, `ld.so.preload`, a service recovery command, a changed Winlogon or BootExecute value);
   - a WMI subscription runs a program or script when an event happens, keeps its script inside WMI, or uses a consumer type BootWatch does not know (one bound to no filter does nothing and is not flagged);
   - on Linux, it runs from a hidden or temporary folder, or any user can change the file.

   A flag is a reason to check an entry, not proof of harm. No flag does not mean safe.

Entries signed by Microsoft, or unchanged from an installed package, are hidden from `list` when nothing is flagged, unless you add `--all`. Every check still compares them.

Every file is hashed on every run, because a file's size and time are easy to fake. Checking a signature is the slow part, so its result is reused when a file's contents are identical to last time. A check of 653 entries took 1.3 seconds on the Windows 11 PC it was written on.

## What it does not look at

- Browser extensions, Explorer shell extensions, Winsock providers and boot sectors. Sysinternals [Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns) covers more Windows locations; BootWatch adds a saved baseline with change reports, Linux, JSON and Markdown output, and open source.
- WMI subscriptions outside `root\subscription` and `root\default`. A consumer type has to be registered in a namespace before it can be used there, and the standard ones are registered in these two; reading all of them (309 namespaces on a test PC) took about a minute. Temporary subscriptions, which end when the program that made them stops, are not startup entries and are not listed.
- Manual services without a trigger. They start only when a program asks for them.
- The registry of a Windows account that is not signed in: Windows has not loaded it, and BootWatch does not load it. That is listed under "could not be read", and what was seen there before shows as `? UNREAD`, not removed. That alone does not count as a change.
- Whether a signed file is harmful. A valid signature says who made a file, not that it is safe.
- macOS startup items. The macOS build can check Linux files with `--root` and compare saved snapshots.
- Which package a file belongs to on Fedora, Arch and other systems without dpkg. There, a package update shows as a change, because nothing tells it from a replacement.
- Someone with root rights can change dpkg's records too, so a match is a reason for less noise, not proof.
- What a script does beyond a few fixed patterns. DLL sideloading is not detected.
- When an entry runs several programs (Userinit with a list, several `ExecStart` lines), the file followed is the first one; the full command is still compared.
- The baseline is a plain file: someone with rights to change startup entries can also change it. Keep a copy elsewhere (`bootwatch save`) if that matters.

## Data and privacy

BootWatch makes no network connections at all. It reads the registry, task definitions and files, and writes only its own baseline and cache in `%LOCALAPPDATA%\bootwatch` (Linux: `~/.local/state/bootwatch`), plus the files you name with `--report` or `save`. `save` replaces a file only if it is an earlier snapshot. Snapshots contain program paths, which can include user names; keep that in mind before sharing one.

## Build from source

```
cargo build --release
cargo test
```

Rust 1.89 or newer. The end-to-end tests check a made-up Linux system in a temporary folder, so they run the same on every OS and change nothing real. The Windows places are tested on a temporary, made-up registry that only the test process sees.

## Licence

MIT or Apache-2.0, at your option. Made by [LAZYFROG, kindware.dev](https://kindware.dev).
