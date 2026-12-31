% ROOTLINE(1) Rootline 0.4 | Endpoint investigation
% Rootline
% December 2026

# NAME

rootline — review endpoint activity and trace recorded process ancestry

# SYNOPSIS

    python3 rootline.py [CAPTURE] --console [--year YYYY --offset=±HHMM]
    python3 rootline.py CAPTURE [--auto | --event N] [--html NEWFILE]
                        [--commands] [--json] [--year YYYY --offset=±HHMM]
    python3 rootline.py --live PID [--html NEWFILE] [--json]
    python3 rootline.py --help | --version
    python3 rootline.py --manual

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
    leads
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
:   Load the bundled Windows example or a single local evidence file. Successful
    loads replace the current case. A failed load preserves the previous case.
    Verify status before exporting. Start with --year and --offset for classic
    SSH logs. Use absolute paths when the working directory is uncertain.

**live PID**
:   Load a snapshot of one visible Linux process and its current parents.
    Does not record arguments, inspect sockets or monitor future activity.

**status** / **clear**
:   Show the source name, SHA-256, counts and selection, or release the loaded
    case from the session. Clear does not delete reports or terminal scrollback.

**events** / **search TEXT** / **more**
:   List source events, search summary fields and identity without regard to
    case, or show the next 15 rows. Searches use literal substrings. Raw commands
    are omitted. More acts on the most recent events, activity or search list.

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

**--auto**
:   Select the first lead in rule order RL04, RL02, RL01, RL03, then source
    order. This is a review order, not a probability or severity score.
    Select the success for RL04 and first evidence otherwise. Without a match
    show the inventory. Without either selector always list the inventory.

**--event N**
:   Focus a 1-based source ordinal. Cannot be combined with --auto.

**--html PATH**
:   Write a new interactive report. Fails if the path exists. On Linux only
    the current user can read the new file. Long terminal
    previews are shortened when HTML is requested. JSON remains complete for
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

# WINDOWS EVIDENCE

Analyze a trusted local EVTX on Windows with Windows PowerShell and Get-WinEvent.
Copy an archive into a private local evidence directory first.

    py -3 rootline.py .\Security.evtx --auto --html security-review.html

For cross-platform analysis, export a bounded Sysmon window from a machine
where logging is already enabled and you have read permission.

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
sorted in UTC. EVTX conversion requests oldest first. Compare by record ID,
host and time, not just the ordinal. Binary EVTX conversion is Windows-only.
XML accepts UTF-8 or BOM-marked UTF-16, concatenated Event elements, an Events
wrapper, or Linux Sysmon XML with syslog prefixes. Comments, DTDs, CDATA,
escaped XML, truncated events and arbitrary XML namespaces with prefixed Event
tags are outside the supported format. Use trusted exports.

# LINUX EVIDENCE

    python3 rootline.py --live $$ --html shell.html
    python3 rootline.py linux.log --auto --html linux-review.html
    python3 rootline.py ssh-example.log --auto --json > login.json

Collect existing SSH service logs without changing service configuration.
Choose your system's unit and a new destination. Access depends on journal
permissions. Journal JSON must contain one object per line.

    (umask 077; set -C; journalctl -u ssh.service -u sshd.service \
      --since yesterday --no-pager -o json > sessions.jsonl)
    python3 rootline.py sessions.jsonl --auto --html sessions.html

For a known single-year classic syslog capture, supply its actual offset.

    python3 rootline.py auth.log --year 2026 --offset=-0600 --console

The parser recognizes sshd, sshd-session and sshd-auth password, publickey and
common keyboard-interactive success/failure messages. A "message repeated N
times" summary counts as N attempts at the time of the summary. PAM-only lines
and unrelated messages are skipped. The source address is always the last one
in the message, because the user name is chosen by whoever connects. Journal
records need a matching _COMM when that field is present. Plain text logs have
no such protection: any local program may write a line that claims to be sshd. Sysmon XML and SSH are
separate input modes. Do not concatenate different formats.

# REPORT CONTROLS

Open the HTML locally in a modern browser with JavaScript enabled. Use the
arrows to review capture-wide leads. Select evidence numbers to expand records.
The ancestry panel stays on the initial focus. To change the tree, choose a
new focus in the console and export a new report. Search #4 for an exact event,
or filter by text, activity, selected lead, event type or marked rows. Each
page shows at most 25 records. Reset restores the full timeline. Expand a row
to mark it. Save marked rows downloads a JSON subset with the source digest.
Marks are temporary. Printing covers only the current view. The complete HTML
still contains all supported events and potentially sensitive identifiers.

# CORRELATION AND RULES

Sysmon IDs 1, 3, 5, 11–14, 22, 23 and 26 are supported. The engine links
processes by host and process GUID, checks recorded creation and exit times,
and stops on duplicate starts, missing parents, impossible order or cycles.
Treat GUIDs and hostnames as untrusted evidence. No clock correction or
cross-host attribution is performed. A parent link alone cannot prove intent.
Windows Security 4688 is a separate audit record. A possible duplicate RL03
observation requires one isolated Sysmon and Security pair sharing hostname,
numeric PID, case-folded image path and timestamps within one second. Both
source numbers survive. This pairing never creates a parent edge.

**RL01**
:   The same Sysmon process initiates a connection and writes a named file
    more than zero and at most 60 seconds later. Requires a unique start and
    matching image. Uses the most recent qualifying connection. Normal
    downloads match. Slow transfers, missing telemetry and separate writers
    can be missed.

**RL02**
:   Sysmon 13 sets a named value directly under CurrentVersion Run or RunOnce.
    Verify the full registry path and program signature. Policy entries and
    other persistence mechanisms are outside this rule.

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
for broader case timelines. Rootline does not execute Sigma or import those
tools' proprietary results. For the user's whoseclock and backtrail workflows,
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
