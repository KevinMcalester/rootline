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

| It reads | From |
|---|---|
| Windows event logs (`.evtx`) on any system, or exported XML | Sysmon, Security, System, PowerShell, Defender, Task Scheduler, WMI, Remote Desktop, BITS, SQL Server |
| Linux audit logs (`audit.log`) | Commands with their arguments, connections, files, logins, accounts |
| Sysmon for Linux, OpenSSH logs, journal JSON | Processes and logins |

It also says when a log looks wrong: damaged records, blocks that do not match
their own checksum, and jumps in the record numbers.

## What it looks for

58 built-in checks, from "Office started a command tool" to "backups deleted".
Each has a level, a [MITRE ATT&CK](https://attack.mitre.org/) technique, the
reason it fired, a harmless explanation and what to check next. `--checks`
lists them. `--sigma` adds rules from [SigmaHQ](https://github.com/SigmaHQ/sigma)
(needs PyYAML).

## How good is it?

Tested on public recordings. 157 of the 278 attack recordings were set aside and
used once, after the checks were finished.

| | Medium or high lead |
|---|---|
| Attack recordings studied while writing the checks | 86 of 121 |
| Attack recordings never looked at | **78 of 157** |
| The same 157 with Sigma rules added | **122 of 157** |

On two clean machines held back in the same way it raised 2 high leads in 126,845
records (Windows 7) and 13 in 432,517 (a server being set up). Mistakes found there
were then fixed, which brought the server down to 2.

So use it with Sigma rules, and never read "no leads" as "clean". Details, and
what was seen while writing which check, are in [RESEARCH.md](RESEARCH.md).

A lead is a reason to look, not a verdict. Reports contain user names, addresses
and host names. Keep them private.

## More

* [MANUAL.md](MANUAL.md): every command, how to collect evidence, limits
* [RESEARCH.md](RESEARCH.md): design notes, tests, speed and known errors
* `debian/`: files to build a package for Kali or Debian
* Tests: `python3 -m unittest`

## License

Copyright (C) 2026 KevinMcalester

[AGPL-3.0-or-later](LICENSE). You may use, change and share it, also at work. If
you pass on a changed version, or let others use one over a network, you have to
share its source under the same license. There is no warranty.
