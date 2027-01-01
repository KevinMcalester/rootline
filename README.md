# Rootline

Rootline reads the logs of a computer you are worried about and shows what
happened, in order, with the reason for every lead. Give it a folder of logs.
It groups what belongs together into stories, puts the strongest first, traces
which program started which, and writes one report page you can open offline.

It never contacts the network and never changes the evidence. It needs Python
3.11 or newer and nothing else.

## Start

    git clone https://github.com/KevinMcalester/rootline
    cd rootline
    python3 rootline.py --console

On Windows, double-click `Rootline.cmd`, or `Demo.cmd` to open a sample report.
At the prompt, try the built-in fictional case:

    demo
    stories
    use 1
    tree
    report investigation.html

## Use it on your own evidence

    python3 rootline.py C:\cases\pc7 --html pc7.html        a folder of logs
    python3 rootline.py Security.evtx Sysmon.evtx            several files
    python3 rootline.py audit.log --auto                     follow the strongest lead
    python3 rootline.py logs/ --sigma sigma/rules            add community rules
    python3 rootline.py --live $$                            a running Linux process

## Ask your own questions

    python3 rootline.py logs/ --search "kind=Connection dst=public | rare name,dst"
    python3 rootline.py logs/ --search "name=powershell.exe cmd:http | around 5m"
    python3 rootline.py logs/ --hunt beacons                 steady contact with one place
    python3 rootline.py logs/ --hunt all                     every ready-made search
    python3 rootline.py logs/ --known goodlogs/              only what is new since then
    python3 rootline.py logs/ --indicators list.txt          your own addresses, names, hashes
    python3 rootline.py logs/ --search "* | count account" --csv accounts.csv

A search can filter, count, find the rarest, follow parents and children, show what
happened around a record and find quiet gaps. 27 searches are ready to use, among
them rare programs, logins between machines, odd hours and random-looking names.
`--hunts` lists them. The report page understands the same searches.

Give it the logs of several machines and it joins activity that moved from one to
another into one story.

| It reads | From |
|---|---|
| Windows event logs (`.evtx`) on any system, or exported XML | Sysmon, Security, System, PowerShell, Defender, Firewall, AppLocker, DNS, Task Scheduler, WMI, Remote Desktop, BITS, USB, SQL Server, Exchange |
| Windows events saved as JSON | Winlogbeat, NXLog, evtx_dump, Velociraptor, Azure Monitor |
| Linux audit logs (`audit.log`) | Commands with their arguments, connections, files, logins, accounts |
| Sysmon for Linux, `auth.log`, journal JSON | Processes, logins, sudo, accounts, cron |
| Web server logs | Apache, Nginx, IIS |

It also says when a log looks wrong: damaged records, blocks that do not match
their own checksum, and jumps in the record numbers.

## What it looks for

140 built-in checks, from "Office started a command tool" to "backups deleted".
Each has a level, a [MITRE ATT&CK](https://attack.mitre.org/) technique, the
reason it fired, a harmless explanation and what to check next. `--checks`
lists them. `--sigma` adds rules from [SigmaHQ](https://github.com/SigmaHQ/sigma)
(needs PyYAML).

## How good is it?

Version 0.7 had a blind test. Two public sets of attack recordings were split in two
before anything was opened. One half was used to improve the checks, the other was
run once afterwards.

| Medium or high lead | 0.7 |
|---|---|
| **Event logs never seen before** | **69 of 146** |
| The same logs, with Sigma rules added | 82 of 146 |
| **JSON exports never seen before** | **43 of 61** |
| Event logs used while improving the checks | 104 of 144 |
| Four clean machines, leads in 1.49 million records | 54 |

On its own it misses about half of what it has not seen. Many of these recordings hold
one ordinary action, such as a single login. The clean machines were used to quiet the
checks, so expect more false alarms on yours.

So use it with Sigma rules, and never read "no leads" as "clean". Details, and
what was seen while writing which check, are in [RESEARCH.md](RESEARCH.md).

A lead is a reason to look, not a verdict. Reports contain user names, addresses
and host names. Keep them private.

## More

* [MANUAL.md](MANUAL.md): every command, how to collect evidence, limits
* [RESEARCH.md](RESEARCH.md): design notes, tests, speed and known errors
* `fast/`: optional Rust part that reads large logs about twice as fast, with the same answers
* `debian/`: files to build a package for Kali or Debian
* Tests: `python3 -m unittest`

## License

Copyright (C) 2026 KevinMcalester

[AGPL-3.0-or-later](LICENSE). You may use, change and share it, also at work. If
you pass on a changed version, or let others use one over a network, you have to
share its source under the same license. There is no warranty.
