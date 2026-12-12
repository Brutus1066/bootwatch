# Changelog

## 0.1.0 (2026-12-12)

First release.

- Lists everything set to start automatically. Windows: Run and RunOnce keys (with Task Manager's on/off state), startup folders, services and drivers, scheduled tasks (hidden ones included), Winlogon, BootExecute, IFEO debuggers, SilentProcessExit monitors, AppInit_DLLs, Active Setup and LSA packages. Linux: systemd units (with drop-ins, timers, sockets and paths), cron, desktop autostart, init.d, rc.local, ld.so.preload and shell startup files.
- Finds the file each entry runs, hashes it with SHA-256 and, on Windows, checks its signature in the file or the Windows catalogs, offline.
- `check` saves a baseline on the first run and then shows what is new, changed or removed. Files updated by the same signer, still the same program, are shown separately and do not count unless `--strict`. Every file is hashed on every run.
- Flags entries worth a look, by fixed rules.
- `list`, `accept`, `save`, `diff`, `demo`, an interactive menu, `--json`, `--report` (.md or .json), `--root` for a Linux system's files under a folder.
- Read-only, no network connections. Exit codes: 0 no changes, 2 changes, 1 error.
