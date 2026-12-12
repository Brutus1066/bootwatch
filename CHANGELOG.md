# Changelog

## 0.2.0 (2026-12-12)

- WMI event subscriptions on Windows (`root\subscription` and `root\default`): one entry per consumer, with what it runs and the queries of the filters bound to it. Any change to the consumer, a binding or a filter counts. Flagged when a command-line or script consumer is bound to a filter, when a script is kept inside WMI, and for consumer types BootWatch does not know. Windows' own Service Control Manager subscription is recognised by its exact definition and hidden from `list` unless `--all`.
- An entry that is not seen in a place that could not be read this time is shown as `? UNREAD`, not as removed. It still counts as a change (exit 2), and `accept` keeps it in the baseline. Before, it showed as removed.
- Snapshots record which kinds of entry were looked for and which could not be fully read. Baselines from 0.1 still load; WMI subscriptions show as new on the first check after the upgrade, with a note saying why.
- The demo shows a new WMI subscription.

## 0.1.0 (2026-12-12)

First release.

- Lists everything set to start automatically. Windows: Run and RunOnce keys (with Task Manager's on/off state), startup folders, services and drivers, scheduled tasks (hidden ones included), Winlogon, BootExecute, IFEO debuggers, SilentProcessExit monitors, AppInit_DLLs, Active Setup and LSA packages. Linux: systemd units (with drop-ins, timers, sockets and paths), cron, desktop autostart, init.d, rc.local, ld.so.preload and shell startup files.
- Finds the file each entry runs, hashes it with SHA-256 and, on Windows, checks its signature in the file or the Windows catalogs, offline.
- `check` saves a baseline on the first run and then shows what is new, changed or removed. Files updated by the same signer, still the same program, are shown separately and do not count unless `--strict`. Every file is hashed on every run.
- Flags entries worth a look, by fixed rules.
- `list`, `accept`, `save`, `diff`, `demo`, an interactive menu, `--json`, `--report` (.md or .json), `--root` for a Linux system's files under a folder.
- Script hosts are followed to the script, unquoted paths are read the way Windows reads them, systemd units are found in systemd's own order with every drop-in, and any change to a unit's files counts.
- A deleted baseline is reported (exit 2), and `accept` lists what it accepts.
- Read-only, no network connections. Exit codes: 0 no changes, 2 changes, 1 error.
