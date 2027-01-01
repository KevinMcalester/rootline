% ROOTLINE(1) Rootline 0.7 | Endpoint investigation
% Rootline
% January 2027

# NAME

rootline — review endpoint activity and trace recorded process ancestry

# SYNOPSIS

    python3 rootline.py [CAPTURE ...] --console [--sigma PATH]
    python3 rootline.py CAPTURE [CAPTURE ...] [--auto | --event N | --events]
                        [--html NEWFILE] [--level low|medium|high]
                        [--sigma PATH] [--commands] [--json]
                        [--year YYYY --offset=±HHMM]
    python3 rootline.py CAPTURE [CAPTURE ...] --search QUERY | --hunt NAME
                        [--from TIME] [--to TIME] [--zone=±HHMM]
                        [--csv NEWFILE] [--json]
    python3 rootline.py CAPTURE [CAPTURE ...] --indicators FILE
    python3 rootline.py CAPTURE [CAPTURE ...] --known GOODLOGS [...]
    python3 rootline.py --live PID [--html NEWFILE] [--json]
    python3 rootline.py --help | --version
    python3 rootline.py --manual | --checks | --hunts

On Windows use **py -3** in place of **python3**. Keep the ui directory with
the Python files. Python 3.11 or newer is required. Check with py -3 -V or
python3 -V. No administrator rights are needed to read the supplied examples.

# QUICK START

Extract everything before running a launcher. Start in the directory that
contains rootline.py, windows.xml and the ui folder. In PowerShell, confirm
with Get-ChildItem. If you cannot find the file, locate it with

    Get-ChildItem "$HOME\Downloads" -Filter rootline.py -Recurse

A fresh download in the standard Windows Downloads folder can be unpacked with

    $dest = Join-Path $HOME 'Downloads\rootline'
    Expand-Archive "$HOME\Downloads\rootline-main.zip" -DestinationPath $dest
    Set-Location $dest\rootline-main
    py -3 rootline.py --console

If already extracted, use Set-Location with the existing folder. Double-click
Rootline.cmd to start in the program directory. Demo.cmd creates and opens an
example report. PowerShell users can also read Get-Help .\Rootline.ps1 -Full.
If local policy blocks .ps1 files, use Python directly.

On Linux from your download directory

    unzip rootline-main.zip
    cd rootline-main
    python3 rootline.py --console

Use sh ./rootline instead of python3 rootline.py if desired. If Rootline was
installed as a package, type rootline from any directory. To open this
manual use man -l ./rootline.1, python3 rootline.py --manual or MANUAL.html.

# FIRST INVESTIGATION

At the rootline prompt type the following commands individually.

    demo
    status
    stories
    use 1
    tree
    activity
    search 192.0.2.45
    focus 4
    report investigation.html
    exit

Expect five supported events and one lead. In the fictional capture explorer.exe
started sync.exe, which started fetch.exe. Event 4 records an outbound connection
to 192.0.2.45 and event 5 records a write one second later. Both reference
fetch.exe. No bytes, payload or file hash link the two. A legitimate updater
could produce the same evidence. Review the file hash and proxy logs before
deciding whether the download was unauthorized.

For a second example use open ssh-example.log, leads, use 1, activity and
report login.html. It shows three failures and a successful login. Check
whether the account owner recognized the source. No credentials are tried.

# CONSOLE COMMANDS

**help** or **help COMMAND**
:   List commands or describe one. Command names complete with Tab on systems
    where Python cmd has readline support. The prompt displays the focus number.
    Use plain paths with spaces or enclose them in quotes. No shell expansion
    other than a leading home-directory tilde. No command history is saved by
    Rootline to disk.

**demo** / **open PATH**
:   Load the bundled Windows example, a local evidence file or a folder. Successful
    loads replace the current case. A failed load preserves the previous case.
    Verify status before exporting. Start with --year and --offset for classic
    SSH logs. Use absolute paths when the working directory is uncertain.

**live PID**
:   Load a snapshot of one visible Linux process and its current parents.
    Does not record arguments, inspect sockets or monitor future activity.

**status** / **clear**
:   Show the source name, SHA-256, counts and selection, or release the loaded
    case from the session. Clear does not delete reports or terminal scrollback.

**events** / **search QUERY** / **more**
:   List source events, search every field, or show the next 15 rows. See
    SEARCHING. More acts on the most recent events, activity or search list.

**hunt [NAME]**
:   Without a name, list the ready-made searches. With one, run it.

**around [5m]**
:   Everything on the same machine close to the selected record.

**indicators FILE**
:   Look for your own addresses, names and hashes. See INDICATORS.

**csv PATH**
:   Save the last search or hunt for a spreadsheet.

**stories**
:   Show leads grouped by what belongs together, strongest first. Leads share a
    story when they come from the same process tree or the same Linux login.

**leads [PAGE]**
:   Show ten leads per page. The first column is a lead number. Bracketed
    numbers identify source events, displayed up to eight per lead.

**use NUMBER**
:   Explain one lead and select its primary event. Use 1 selects lead one.
    The host and process association comes from the selected record.

**focus NUMBER** / **focus #NUMBER**
:   Select an event directly. Focus 1 selects source event one, independent of
    lead order. Source numbers include ignored records. They differ from a
    Windows EventID, EventRecordID and PID.

**tree** / **activity**
:   Show the recorded parent chain or the full observed lifetime of the selected
    process and its linked descendants. An authentication event shows its matching
    sequence if available. A standalone 4688 has no trusted process ancestry.

**report PATH**
:   Create a new self-contained HTML report. Use a fresh filename in a writable,
    private directory. All supported records are embedded, even when a focus is
    selected. Console reports omit command lines.

**quit** / **exit**
:   Close the session. There is no shell escape or remote command facility.

# OPTIONS

**--console**
:   Interactive session. Accepts an optional initial file, year and offset.
    Running without arguments on an interactive terminal also starts the console.

**CAPTURE ...**
:   One or more files, or a folder. A folder is searched for .evtx, .xml, .log,
    .json and .jsonl files, including numbered old logs. Source numbers continue
    from file to file. Files that hold nothing usable are named and passed over.
    Windows events saved as JSON by other tools are read too, one object per line
    or one list: Winlogbeat, NXLog, evtx_dump, Velociraptor and the tables of
    Azure Monitor.
    Without a selector the stories are shown.

**--auto**
:   Follow the strongest lead. For RL04 the successful login is selected, and
    the first record otherwise.

**--events**
:   List every supported record instead of the stories.

**--level low|medium|high**
:   Hide leads below this level. The level says how rarely the thing happens in
    ordinary use. It is not a probability.

**--sigma PATH**
:   Also run Sigma rules from a file or folder. Needs PyYAML. Rules for sources
    Rootline does not read, or with parts it does not support, are skipped and
    counted. Sigma rules are written by others and have their own license.

**--search QUERY**, **--hunt NAME**, **--hunts**
:   Ask a question, run a ready-made search, or list those. --hunt all runs
    every one. Command lines are shown when the search asks for them.

**--indicators FILE**
:   Also report records that hold an entry from your list.

**--known PATH ...**
:   Logs from a time or machine you trust. See KNOWN GOOD LOGS.

**--from TIME**, **--to TIME**, **--zone=±HHMM**
:   Limit leads and searches to a period in UTC. The zone is used for hour, day
    and date in searches and for the odd-hours hunt.

**--csv NEWFILE**
:   Write search or hunt results to a new file. Cells that a spreadsheet would
    run as a formula are made harmless.

**--checks**
:   List the built-in checks.

**--event N**
:   Focus a 1-based source ordinal. Cannot be combined with --auto.

**--html PATH**
:   Write a new interactive report. Fails if the path exists. On Linux only
    the current user can read the new file. Long terminal
    previews are shortened when HTML is requested. Above 20,000 records the page
    holds the leads and what surrounds them, and says so. JSON remains complete for
    the selected scope.

**--commands**
:   Include available command lines in text and HTML plus parent commands and
    registry details in HTML. These can contain secrets. Avoid sharing.

**--json**
:   Write JSON to stdout. Findings cover the capture. Inventory contains all
    supported rows unless focused, when lineage and activity replace inventory.
    Raw parsed event fields may include secrets regardless of --commands.
    The banner goes to stderr. JSON is an output format, not a case import.

**--year YYYY --offset=±HHMM**
:   Assign a known year and fixed numeric UTC offset to English month-name
    OpenSSH syslog records. Use --offset=-0600 for a negative offset. Split
    captures spanning a year boundary or a daylight saving transition. Prefer
    timezone-aware input. Month names require a compatible system locale.

**--live PID**
:   Linux only. Read /proc for a currently visible process and its parent chain.
    Time is estimated from boot time and kernel ticks. Identity uses boot ID,
    PID and start ticks. A changed process can cause a retry error. Reparenting
    can hide original launchers. A snapshot digest covers normalized records.

**-h**, **--help**, **--version**, **--manual**
:   Show usage, the version or the full guide.

# SEARCHING

A search is a filter, and after | what to do with the result.

    name=cmd.exe account:svc               both must match
    port>1024 or ip=10.0.0.0/8             numbers and networks
    kind=Connection not dst=private        leaving something out
    cmd~"enc\\w* "                         a pattern
    after:2026-10-01T08:00 level=high      a time in UTC, records behind leads
    kind=Connection | rare name,dst        rarest pairs first
    kind="DNS query" | distinct name by site
    name=powershell.exe | around 2m        what else happened then
    guid=... | tree                        parents and children

= is the whole value and may hold *. : is a part of it. ~ is a pattern. Capitals
do not matter. A comma means either. A word alone looks in every field. Use quotes
around spaces. A wrong field name is refused with a suggestion, so an empty answer
means nothing matched.

**Fields.** name, parentname, folder, ext, cmd, path, kind, host, id, time, hour,
day, date, src, dst, ip, port, file, reg, account, hash, domain, site, script,
service, task, pipe, share, length, rule, level, story, log and every field name
that is in the log itself.

**Steps.** count, rare, distinct X by Y, min N, max N, first N, last N, show,
around, tree, per 1h, gaps 30m, sort. They run from left to right.

**Ready-made searches**

| Name | Shows |
|---|---|
| programs | Programs that started least often |
| pairs | Rarest parent and child programs |
| long-commands | Longest command lines |
| built-in-tools | Tools that come with the system and are often misused |
| remote-tools | Remote control software |
| downloads | Commands that fetch something |
| startup | Everything that starts by itself |
| logins | Who logged in, from where and how |
| failed-logins | Failed logins by source |
| outside | Programs that talked to the internet |
| ports | Uncommon destination ports |
| lookups | Rarest sites looked up |
| accounts | Changes to accounts and groups |
| borrowed-logins | Other credentials used from a running session |
| devices | USB and other devices plugged in |
| deleted | Files removed, by program |
| crashes | Programs and services that crashed |
| web-errors | Addresses that caused most web errors |
| web-pages | Web pages requested least, that answered |
| beacons | Steady contact with the same place |
| silence | Longest stretches without records, per log |
| clock | Times that do not fit their order |
| movement | Logins from one machine to another, in order |
| odd-hours | Logins at night or at the weekend |
| random-names | Programs, services and tasks with random-looking names |
| name-tunnels | Sites with many long, different names under them |
| new-programs | Programs first seen in the last tenth of the log |

A hunt is a place to start reading and not a verdict. Most of what it lists is
ordinary. beacons, silence and clock need enough records to say anything.

# INDICATORS

    python3 rootline.py logs/ --indicators list.txt

One entry on a line, or the first column of a table. Addresses, networks such as
198.51.100.0/24, domains with everything under them, MD5, SHA-1 and SHA-256, and
file names. Entries written as 203.0.113[.]7 or hxxps://bad.example are
understood. Lines it cannot read are counted. A match becomes lead RL70. Old lists
match innocent machines, because addresses change hands.

# KNOWN GOOD LOGS

    python3 rootline.py today/ --known lastmonth/
    python3 rootline.py today/ --known lastmonth/ --search "new=* | count new,name"

Rootline lists what the good logs do not show: programs, parents and children,
services, tasks, start-up settings, sites, ports, drivers and accounts. Low and
medium leads that the good logs show in the same way are left out and counted. High
leads always stay. User names, identifiers and numbers in paths are ignored when
comparing, so a new version of a program is not new.

If the trouble had already begun in the good logs, the comparison hides it. Rootline
says so when they hold high leads of their own. Updates and new software are listed
as new too, so expect to read some ordinary entries.

# SEVERAL MACHINES

Give Rootline the logs of all machines at once. When an account logs in from one of
them to another, and a program, service or task is started there within two minutes,
that becomes lead RL132 and both sides become one story. It needs login records from
the second machine, and Sysmon connections or the sender's name to know the first.
The clocks of the machines should agree. --hunt movement lists all such logins.

# WINDOWS EVIDENCE

Copy the logs from C:\Windows\System32\winevt\Logs into a private folder, or save
them from Event Viewer. Rootline reads .evtx files itself, on any system.

    python3 rootline.py logs/ --html review.html

**Faster reading.** Large logs are read about twice as fast with the optional part
written in Rust. It has no dependencies and gives the same answers. With Rust
installed, run

    cd fast
    cargo build --release

Rootline uses it when it is there and falls back to Python when it is not. Set
ROOTLINE_PYTHON=1 to leave it out. python3 fast/same.py FOLDER compares both
readers on your own logs.

Without it, files above 24 MB are read with several processes. The whole case is held in
memory: about 2.6 GB for an 800 MB Sysmon log with 749,000 records.

The notes at the top name problems with the log itself. A checksum that does not
match can mean editing, damage or a copy made while Windows was still writing. A
jump in record numbers can mean removed records or a filtered export. Someone who
edits a log carefully can fix both, so their absence proves nothing.

Process links need either Sysmon, or Security 4688 with command lines enabled.
For 4688 the parent is found by process number, only while that parent is known
to be running, and only if its name agrees.

To take only part of a log, export it as XML on a machine where logging is
already enabled and you have read permission.

    Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5000 |
      ForEach-Object { $_.ToXml() } |
      Out-File -Encoding utf8 -NoClobber capture.xml
    py -3 rootline.py capture.xml --auto --html review.html
    Start-Process .\review.html

For Security authentication events use the same export pipeline with

    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4688} -MaxEvents 5000 |
      ForEach-Object { $_.ToXml() } |
      Out-File -Encoding utf8 -NoClobber security.xml

Source order follows the export, which may be newest first. Timelines are
sorted in UTC. Compare by record ID, host and time, not just the ordinal.
XML accepts UTF-8 or BOM-marked UTF-16, concatenated Event elements, an Events
wrapper, or Linux Sysmon XML with syslog prefixes. Comments, DTDs, CDATA,
escaped XML, truncated events and arbitrary XML namespaces with prefixed Event
tags are outside the supported format. Use trusted exports.

# LINUX EVIDENCE

    python3 rootline.py --live $$ --html shell.html
    python3 rootline.py linux.log --auto --html linux-review.html
    python3 rootline.py ssh-example.log --auto --json > login.json

Linux audit logs show the most. Rootline reads what the audit rules of that
machine recorded, so a command that was not watched is missing. The log does not
name its machine. The file name is used instead, so web01-audit.log becomes web01.

    sudo cp /var/log/audit/audit.log web01-audit.log
    python3 rootline.py web01-audit.log --html web01.html

Collect existing SSH service logs without changing service configuration.
Choose your system's unit and a new destination. Access depends on journal
permissions. Journal JSON must contain one object per line.

    (umask 077; set -C; journalctl -u ssh.service -u sshd.service \
      --since yesterday --no-pager -o json > sessions.jsonl)
    python3 rootline.py sessions.jsonl --auto --html sessions.html

For a known single-year classic syslog capture, supply its actual offset.

    python3 rootline.py auth.log --year 2026 --offset=-0600 --console

The same files also give sudo commands, su, new and removed accounts, group changes,
password changes and cron jobs. Web server logs from Apache, Nginx and IIS are read
as web requests, and an IIS log needs its #Fields line. A web address is what the
visitor sent. It shows an attempt and not that it worked.

The parser recognizes sshd, sshd-session and sshd-auth password, publickey and
common keyboard-interactive success/failure messages. A "message repeated N
times" summary counts as N attempts at the time of the summary. PAM-only lines
and unrelated messages are skipped. The source address is always the last one
in the message, because the user name is chosen by whoever connects. Journal
records need a matching _COMM when that field is present. Plain text logs have
no such protection: any local program may write a line that claims to be sshd. Sysmon XML and SSH are
separate input modes. Keep different formats in separate files.

# REPORT CONTROLS

The strip at the top shows when things happened. Coloured columns hold a lead.
Select one to jump there. Below it are the eight strongest stories. Select one to
read its first lead.

Open the HTML locally in a modern browser with JavaScript enabled. Use the
arrows to review capture-wide leads. Select evidence numbers to expand records.
The ancestry panel stays on the initial focus. To change the tree, choose a
new focus in the console and export a new report. Search #4 for an exact event,
or filter by text, activity, selected lead, event type or marked rows. The search
box understands the same filters as --search, with count, rare, min, max and first
after |. Select a count to see its records. Each
page shows at most 25 records. Reset restores the full timeline. Expand a row
to mark it. Save marked rows downloads a JSON subset with the source digest.
Marks are temporary. Printing covers only the current view. The complete HTML
still contains all supported events and potentially sensitive identifiers.

# CORRELATION AND RULES

Run --checks for this list. The engine links
processes by host and process GUID, checks recorded creation and exit times,
and stops on duplicate starts, missing parents, impossible order or cycles.
Treat GUIDs and hostnames as untrusted evidence. No clock correction or
cross-host attribution is performed. A parent link alone cannot prove intent.
Windows Security 4688 is a separate audit record. A possible duplicate RL03
observation requires one isolated Sysmon and Security pair sharing hostname,
numeric PID, case-folded image path and timestamps within one second. Both
source numbers survive. This pairing never creates a parent edge.

| Check | Level | Technique | What it means |
|---|---|---|---|
| RL01 | low | T1105 | Outbound connection followed by a file write |
| RL02 | medium | T1547.001 | Startup registry value changed |
| RL03 | medium | T1552.004 | Certificate bundle referenced |
| RL04 | high | T1110 | Login accepted after repeated failures |
| RL10 | high | T1204.002 | Office or reader program started a command tool |
| RL11 | high | T1505.003 | Web or database service started a command tool |
| RL12 | medium | T1059.001 | PowerShell ran an encoded command |
| RL13 | high | T1059.001 | Script downloaded content and ran it |
| RL14 | high | T1218 | Windows tool used to fetch or run remote content |
| RL15 | high | T1490 | Recovery copies removed or recovery disabled |
| RL16 | high | T1070.001 | Event log or history cleared |
| RL17 | high | T1003 | Stored credentials accessed |
| RL18 | high | T1036.005 | System program name in the wrong folder |
| RL19 | low | T1204 | Program ran from a shared or temporary folder |
| RL20 | high | T1543.003 | Service installed with an unusual command |
| RL21 | low | T1543.003 | New service installed |
| RL22 | medium | T1053.005 | Scheduled task runs a script or user-folder program |
| RL23 | medium | T1136 | Account created |
| RL24 | high | T1098 | Account given administrator rights |
| RL25 | high | T1562 | Protection or logging switched off |
| RL26 | high | T1204 | Security software found something |
| RL27 | medium | T1055 | Code started inside another program |
| RL28 | high | T1546.003 | Program tied to a Windows management event |
| RL29 | high | T1110.003 | One source tried many accounts |
| RL30 | medium | T1110.001 | Many failed logins from one source |
| RL31 | high | T1021 | Command run from another machine |
| RL32 | medium | T1547 | Hidden start-up place changed |
| RL33 | high | T1548.002 | Windows approval prompt likely avoided |
| RL34 | medium | T1082 | Several look-around commands in a row |
| RL35 | high | T1036.003 | Known tool running under another name |
| RL36 | medium | T1558 | Old-style Kerberos ticket requested |
| RL37 | high | T1003.006 | Password data requested from a domain controller |
| RL38 | low | T1021.002 | Administrator share opened over the network |
| RL39 | medium | T1569.002 | Service control over the network |
| RL40 | high | T1036.007 | Program disguised as a document |
| RL41 | medium | T1068 | Driver without a valid signature loaded |
| RL44 | high | T1059.001 | PowerShell text matches known attack toolkits |
| RL45 | high | T1059.003 | Command window started by a program that should not need one |
| RL46 | high | T1572 | Remote desktop reached through a tunnel |
| RL47 | medium | T1550.002 | Login made with borrowed credentials |
| RL48 | medium | T1574 | Program file placed in the Windows folder by a user program |
| RL49 | medium | T1574.001 | Windows program loaded a library from a user folder |
| RL50 | high | T1105 | Downloaded script sent straight to a shell |
| RL51 | high | T1059.004 | Interactive shell opened through a script or network tool |
| RL52 | high | T1218 | Program started through the system loader |
| RL53 | high | T1003.008 | Password file read with a general tool |
| RL54 | medium | T1552.004 | Private key read with a general tool |
| RL55 | medium | T1040 | Network traffic capture started |
| RL56 | high | T1485 | Backups or a whole folder deleted |
| RL57 | medium | T1531 | Account deleted |
| RL58 | medium | T1059 | Program ran from a temporary or hidden folder |
| RL59 | low | T1489 | Service stopped by hand |
| RL60 | medium | T1543 | Start-up or login file changed on Linux |
| RL61 | medium | T1112 | Remote desktop settings changed |
| RL62 | medium | T1055 | Program opened a system process with full rights |
| RL63 | medium | T1204.002 | Script file opened from a user or download folder |
| RL64 | medium | T1197 | Background transfer from an unusual address |
| RL65 | high | T1505.001 | Database command feature switched on |
| RL66 | medium | T1027 | Command text made hard to read |
| RL67 | medium | T1564.003 | PowerShell with a hidden window and limits ignored |
| RL68 | medium | T1482 | Company directory searched from the command line |
| RL69 | low | T1219 | Remote control software ran |
| RL70 | varies | | Record matches your own indicator list |
| RL71 | medium | T1560.001 | Archive made with a password |
| RL72 | medium | T1567 | Files sent out with a transfer tool |
| RL73 | medium | T1572 | Tunnel or port forward opened |
| RL74 | high | T1070 | Traces removed from the disk |
| RL75 | high | T1486 | Many files rewritten with a new ending |
| RL76 | high | T1486 | Same instruction note left in many folders |
| RL77 | high | T1112 | Password protection weakened in the registry |
| RL78 | high | T1546.008 | Login screen helper replaced |
| RL79 | medium | T1546.015 | Program component redirected for one user |
| RL80 | high | T1564.004 | Program hidden behind another file |
| RL81 | medium | T1553.004 | Trusted root certificate added |
| RL84 | high | T1098 | Directory entry changed in a way that can take over an account |
| RL85 | medium | T1136.002 | Computer account created by a person |
| RL86 | high | T1134.005 | Hidden rights or recovery password changed on a domain controller |
| RL87 | medium | T1070.006 | Clock changed by more than five minutes |
| RL88 | medium | T1562.004 | Firewall opened for a program or port |
| RL91 | medium | T1562.010 | Old PowerShell version started |
| RL92 | medium | T1021.002 | Whole drive shared on the network |
| RL93 | high | T1555.003 | Saved browser passwords or cookies copied |
| RL94 | medium | T1218.011 | Library from a user folder started with a Windows tool |
| RL95 | high | T1204.004 | Command pasted into the Run box |
| RL96 | high | T1505.003 | Web server wrote a page that can run code |
| RL97 | high | T1068 | Driver known to have a serious weakness loaded |
| RL98 | high | T1562.001 | Security software found something and could not remove it |
| RL99 | medium | T1140 | Hidden file decoded with a Windows tool |
| RL100 | high | T1649 | Certificate requested in the name of somebody else |
| RL101 | medium | T1562.001 | Activity recorder stopped or its settings changed |
| RL102 | medium | T1204 | Windows refused to run a program |
| RL103 | high | T1003.003 | Copy of the directory database made |
| RL104 | medium | T1547.006 | Kernel module loaded by hand |
| RL105 | medium | T1548.001 | Program given the rights of its owner |
| RL106 | high | T1574.006 | Library forced into every program |
| RL107 | medium | T1070.006 | File date set back |
| RL108 | medium | T1222.002 | File locked against changes |
| RL109 | high | T1496 | Coin mining software |
| RL110 | high | T1611 | Container started with control over the host |
| RL111 | high | T1552.005 | Cloud access keys requested or read |
| RL112 | high | T1588.002 | Well-known security testing tool ran |
| RL113 | medium | T1053.003 | Scheduled job sent in from another command |
| RL114 | high | T1140 | Hidden text decoded and run |
| RL115 | high | T1053.003 | Scheduled job downloads or hides something |
| RL116 | low | T1190 | Web request that probes for a weakness |
| RL117 | medium | T1190 | Web request that probes for a weakness got a normal answer |
| RL118 | medium | T1548.003 | Administrator rights asked for and refused |
| RL119 | high | T1505.003 | Web page asked to run a system command |
| RL120 | high | T1021 | One account logged in to many machines in a short time |
| RL121 | medium | T1071 | Command tool or user-folder program calls out on a clock |
| RL122 | high | T1558.003 | One account asked for many service tickets |
| RL123 | high | T1136 | Account created and deleted again within a day |
| RL124 | medium | T1595 | One address asked for many pages that do not exist |
| RL125 | medium | T1110 | Several accounts locked out in a short time |
| RL126 | medium | T1018 | One program contacted many machines in the network |
| RL127 | medium | T1021.003 | Script tool talked to the management ports of another machine |
| RL128 | medium | T1055.012 | Windows tool started a system program it has no use for |
| RL129 | low | T1552.001 | Password written in a command |
| RL130 | low | T1564.001 | Program file hidden |
| RL131 | medium | T1059 | Several small oddities in one process tree |
| RL132 | high | T1021 | Activity moved from one machine to another |
| RL133 | medium | T1098 | Account added itself to a group |
| RL134 | medium | T1098 | Account settings made weaker |
| RL135 | medium | T1558.003 | Service name put on a personal account |
| RL136 | high | T1207 | Machine registered as a domain controller by a person |
| RL137 | low | T1484.001 | Group policy changed |
| RL138 | medium | T1484.002 | Trust with another domain added |
| RL139 | high | T1563.002 | Remote session of somebody else taken over |
| RL140 | medium | T1021.003 | Management console started for control from elsewhere |
| RL141 | medium | T1543.003 | Service created for or pointed to an unusual program |
| RL142 | medium | T1197 | Program or script fetched with the transfer service |
| RL143 | high | T1068 | Printer port that writes a program file |
| RL144 | high | T1210 | Machine password reset without a login |
| RL145 | high | T1574 | Name server told to load an extra library |
| RL146 | medium | T1557 | Name entry that answers for every name |
| RL147 | high | T1098 | Database account or role given more rights |
| RL148 | medium | T1505.001 | Database started in single-user mode |
| RL149 | high | T1505.002 | Mail server add-on installed or mailbox taken out |
| RL150 | medium | T1505.002 | Mail server add-on list edited |
| RL151 | medium | T1649 | Rights on the certificate authority changed |
| RL152 | medium | T1018 | One account reached for many machines at once |

More about the first four:

**RL01**
:   The same Sysmon process initiates a connection and writes a named file
    more than zero and at most 60 seconds later. Requires a unique start and
    matching image. Uses the most recent qualifying connection. Normal
    downloads match. Slow transfers, missing telemetry and separate writers
    can be missed.

**RL02**
:   Sysmon 13 sets a named value directly under CurrentVersion Run or RunOnce.
    Verify the full registry path and program signature. The level is low when
    the value points into Program Files.

**RL03**
:   A certutil.exe process references a PFX or P12 argument. Legitimate imports
    match. A file extension cannot prove key theft. Renamed tools can be missed.

**RL04**
:   Three or more strictly earlier failures within five minutes before an
    accepted login with matching host, source IP, channel, domain, username and
    logon type. Supports SSH and Windows 4625/4624 types 3 and 10. Loopback and
    unspecified source addresses are excluded. Success resets the sequence.
    Shared IPs and mistyped passwords can match. Replayed duplicate log lines
    can inflate counts. No successful login does not mean there was no attack.

# INTEROPERABILITY

Keep the original evidence. Use a Velociraptor collection or a Windows export
to obtain a supported EVTX or XML file. Compare a Hayabusa or Chainsaw lead by
host, timestamp, provider and record ID against the same source. Use Timesketch
for broader case timelines. For whoseclock and backtrail workflows,
confirm clock differences separately before interpreting cross-host order.
Rootline preserves original source positions and makes no automatic corrections.

# EXIT STATUS AND TROUBLESHOOTING

Batch mode returns 0 on success, including zero matches. Expected argument,
file and parsing failures return 2. The interactive console handles recoverable
errors and continues. A missing Python launcher, unavailable PowerShell or
interrupted process can produce other codes.

If Python cannot open rootline.py, change to the extracted directory. If there
are no supported events, check provider, event types, encoding, full XML and
journal fields. If no parent appears, check process creation coverage before
and during the capture. If a report exists, choose another filename. For a
blank HTML preview, save and open the file locally or read terminal output.
Large files are processed in memory. Split by time with overlap and keep the
parent process starts when possible. Never treat a partial window as complete.

# VERIFICATION

    python3 -m unittest -v
    python3 evaluate.py
    python3 benchmark.py 100000 --report
    node test_ui.cjs

Benchmarking uses Linux resource accounting. Node is optional for developer
tests. From an already connected SSH workstation, py -3 check_lab.py lab-host
runs the bundled suite in a temporary folder on a known Linux SSH host. Supply
other trusted aliases as separate arguments. Requires Python 3.11+, trusted
host keys and working noninteractive authentication. It transfers the test
code, examples and UI assets. The live test starts a short-lived Python child
and checks its current parent. No machine logs are uploaded. No credentials
are included. Do not put passwords on the command line.
