# Rootline

Rootline helps you answer "how did this process start, and what did it do?" from
saved evidence. It reads Sysmon and Windows Security event XML, OpenSSH logs and
journal JSON, traces the recorded parent chain, lists a few explained leads and
writes one HTML report you can open offline.

It never contacts the network and never changes the evidence. It needs Python
3.11 or newer and nothing else.

## Start

    git clone https://github.com/KevinMcalester/rootline
    cd rootline
    python3 rootline.py --console

On Windows, double-click `Rootline.cmd`, or `Demo.cmd` to open a sample report.

At the prompt, try the built-in fictional case:

    demo
    leads
    use 1
    tree
    report investigation.html
    exit

## Use it on your own evidence

    python3 rootline.py capture.xml --auto --html review.html
    journalctl -u ssh.service -o json --no-pager > sessions.jsonl
    python3 rootline.py sessions.jsonl --auto --html sessions.html
    python3 rootline.py --live $$

Binary `.evtx` files open on Windows only. On Linux, export them to XML first.

## What it looks for

| Lead | Meaning |
|---|---|
| RL01 | A process made an outbound connection, then wrote a file within a minute |
| RL02 | A Run or RunOnce startup value was set |
| RL03 | certutil named a PFX or P12 key bundle |
| RL04 | A login succeeded after three or more failures in five minutes |

A lead is a reason to look, not a verdict. Ordinary updates and mistyped
passwords match too: in 20 scenarios written by the author, 4 of 10 harmless
ones were flagged and 4 of 10 harmful ones were missed. Finding nothing does not
mean a machine is clean.

Reports contain user names, addresses and host names. Keep them private.

## More

* [MANUAL.md](MANUAL.md): every command, how to collect evidence, limits
* [RESEARCH.md](RESEARCH.md): design notes, tests, speed and known errors
* `debian/`: files to build a package for Kali or Debian
* Tests: `python3 -m unittest`

This is a research preview.
