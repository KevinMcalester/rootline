# Rootline 0.7 · Engineering and validation notes

## What informed the design

| Reference | Applied here | Important difference |
|---|---|---|
| [Velociraptor artifacts](https://docs.velociraptor.app/docs/artifacts/) | Separate collection from investigation. Read native evidence or take a scoped Linux snapshot. | No fleet management or VQL. |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Keep rule identifiers alongside an ordered timeline and searchable records. | Fewer rules and slower. Adds process stories, a reason and a harmless explanation per lead. |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | Separate targeted search from automated hunting. Normalize Security and Sysmon fields explicitly. | No MFT parsing or arbitrary rule mapping. |
| [Timesketch](https://timesketch.org/guides/user/basic-concepts/) | Preserve a case context, filter the timeline, mark and export records. | Local file only. Marks are in memory. |
| [Microsoft Defender](https://learn.microsoft.com/en-us/defender-endpoint/investigate-alerts) | Put a process chain beside a complementary timeline and evidence. | No sensor, reputation service or automated containment. |
| [Rapid7 console reference](https://docs.metasploit.com/api/Msf/Ui/Console/LocalFileSystem.html) | Short commands, help, retained context and numbered selection. | Read-only investigation commands only. |

These are design references. Rootline does not bundle or call those projects.
The investigation workflow complements [whoseclock](https://github.com/KevinMcalester/whoseclock)
and [backtrail](https://github.com/KevinMcalester/backtrail) by examining evidence on one endpoint.

## Incident lessons

[Microsoft's Solorigate analysis](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/)
describes malicious code running as part of trusted software. A familiar process
name and apparently normal parent are weak grounds for clearing a host. Rootline
preserves available hashes and the source event. It checks libraries loaded from
user folders only, so a changed library in its normal place stays invisible.

[Mandiant's investigation of 3CX](https://cloud.google.com/blog/topics/threat-intelligence/3cx-software-supply-chain-compromise)
traced the incident back to another compromised software package. The earliest
process in a local capture need not be the entry point. Report boundaries are
explicit. Establishing a supply-chain origin requires separate software provenance,
host and distribution evidence. Neither historical incident was replayed.

## Source and behavior references

* [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and [Linux Sysmon](https://github.com/microsoft/Sysmon-Linux)
* [Windows process auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688), [failure events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) and [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
* [Linux proc stat](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) and [journalctl](https://man7.org/linux/man-pages/man1/journalctl.1.html)
* MITRE ATT&CK [transfer strategy](https://attack.mitre.org/detectionstrategies/DET0060/), [Run keys](https://attack.mitre.org/techniques/T1547/001/), [private keys](https://attack.mitre.org/techniques/T1552/004/) and [brute force](https://attack.mitre.org/techniques/T1110/).
  These references motivate questions. Neither a match nor the selected thresholds
  represent a validated ATT&CK technique identification.

## Version 0.7: what is measured and what is not

### A new blind test

Two public sets that no earlier version had seen were split in two by a hash of each
file name before anything was opened: [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)
(290 event logs) and [Security-Datasets](https://github.com/OTRF/Security-Datasets)
(JSON exports). One half was used to improve the checks. Then the code was fixed, and
the other half was run once. Which of those recordings were missed was not looked at.

| Medium or high lead | 0.7 before this work | 0.7 |
|---|---:|---:|
| Event logs, open half | 58 of 144 | 104 of 144 |
| **Event logs, sealed half** | **55 of 146** | **69 of 146** |
| Event logs, sealed half, with Sigma rules | | 82 of 146 |
| JSON exports, open half | 0 of 72 | 53 of 72 |
| **JSON exports, sealed half** | **0 of 61** | **43 of 61** |
| JSON exports, sealed half, with Sigma rules | | 48 of 61 |
| Clean machines, leads in 1.49 million records | 54 | 54 |

The open half went from 40% to 72%, the sealed half from 38% to 47%. The difference is
what tuning on known recordings is worth, and the lower number is the honest one.
20 of the 146 sealed logs hold no record type that Rootline knows.

Three things came out of it:

* **Records without a template were thrown away.** Some Windows exports write them.
  Rootline called every record in 8 of 144 good files damaged. 0.6 does this too.
* **Windows events saved as JSON could not be read at all.**
* **A command tool set as debugger of a login screen helper counted as normal**, since
  it sits in the Windows folder.

What stays missed is mostly one ordinary action, such as a single login or one lookup
of a group. These recordings are short and made on purpose, so the share found in a
real case will differ.

### The older recordings

On the same recordings the totals did not move: 88 of 121 and 84 of 157. The clean
machines gave one medium lead more, 8 high and 46 medium. What is new helps in
cases these short recordings do not contain.

* **Sigma rules** are first looked up by the values they need, and only the few that
  can match are tried. Same leads as before on three sets of records: 809, 4 and 1.

  | Matching only, 2,485 rules | 0.6 | 0.7 |
  |---|---:|---:|
  | 4,980 attack records | 13.2 s | 2.4 s |
  | 15,743 Sysmon records of a clean machine | 7.2 s | 1.8 s |
  | 2,718 Security records of a clean machine | 9.7 s | 0.2 s |

* **Known good logs.** Tried by cutting two clean Sysmon logs in two, 60% as good and
  the rest as the case. 50,376 records came down to 20 new programs and 30 new parent
  and child pairs, and 68,342 records to 33 and 38. No lead repeated, so how well it
  quiets leads is not measured.
* **Small oddities that add up (RL131).** No gain shown. Studied recordings hold at
  most three of these clues in one process tree, and an installer on a clean machine
  reached four. The limit is five, so it stays quiet. It needs longer recordings.
* **Moves between machines (RL132).** Tested on written examples only. None of the
  recordings holds logs of several machines.
* **Searches in the report page** are compared with the command line in the tests.

## Version 0.6: what changed in the numbers

Same recordings as 0.5, described below. No new ones were collected.

| Medium or high lead | 0.5 | 0.6 |
|---|---:|---:|
| Studied recordings | 86 of 121 | 88 of 121 |
| Other recordings | 78 of 157 | 84 of 157 |
| Four clean machines, high | 20 | 8 |
| Four clean machines, medium | 74 | 45 |
| Four clean machines, low | 129 | 130 |

**This is not a new blind test.** Nobody read which of the 157 were missed, but their
total was known from 0.5 and was seen several times while 0.6 was made. The clean
machines were all used for tuning this time. Most new checks cover things that are
not in these recordings at all, such as web logs, containers and certificates. They
have a harmful and a harmless example in the tests and nothing more.

A first draft raised 943 medium or high leads on the clean machines. 876 came from one
check, because installers keep old file dates. That check now ignores installers, so
a program in a user folder that sets file dates back is usually missed.

**Two readers, one answer.** The Rust reader was compared with the Python reader on
455 clean logs, on three samples of larger logs (42,590 records) and on 360 damaged
copies. Events, notes and damage counts were the same each time. Two whole Sysmon
logs gave the same fingerprint over every field.

| Four-core desktop, Python 3.13 | 0.5 | 0.6 | 0.6 with Rust |
|---|---:|---:|---:|
| 170,854 records, 212 MB, until ready for the checks | 17.3 s | 16.9 s | 8.9 s |
| 125,939 records, 123 MB | | 11.6 s | 6.1 s |

Rust itself needs 1.7 s for the smaller log. The rest is Python taking over the
records. Sigma matching was rewritten and gave the same 319 leads as before on 4,179
records with 2,485 rules, between a sixth and a quarter faster. It is still the slowest part.

## Version 0.5: measured on recorded attacks

None of these recordings are bundled.

| Material | Used for |
|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), 278 Windows logs | Detection |
| [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) 0.8.5, four clean Windows machines | False alarms |
| Audit logs of four Linux machines from a public intrusion exercise | Linux checks |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) rules, medium level and above, 2,751 usable | The --sigma option |

**How it was split.** The 278 logs were divided by a hash of the file name. 121
were studied while writing checks. The other 157 were run once, after the checks
were frozen, and only totals were read. Two of the clean machines were used for
tuning and two were held back in the same way.

| | Medium or high lead | Only low | Nothing Rootline reads |
|---|---:|---:|---:|
| Studied, built-in checks | 86 of 121 | 4 | 11 |
| Held out, built-in checks | 78 of 157 | 11 | 12 |
| Studied, with Sigma | 96 of 121 | | 11 |
| Held out, with Sigma | 122 of 157 | | 12 |

The gap between 71% and 50% is the price of studying a set. Expect the lower
number on new cases. An earlier draft of the checks scored 65 on the held-out
logs, and that total was known before the final run. A lead in a file does not
prove that it names the right record: this was read by hand for studied files
only. The same author chose the checks and ran the test.

**False alarms, built-in checks**

| Clean machine | Records used | High | Medium | Low |
|---|---:|---:|---:|---:|
| Windows 10, many programs being installed (tuning) | 749,332 | 2 | 56 | 8 |
| Windows Server 2022 (tuning) | 173,674 | 1 | 1 | 29 |
| Windows 7 (held back) | 126,845 | 2 | 8 | 42 |
| Windows Server 2022 while becoming a domain server (held back) | 432,517 | 13 | 22 | 9 |

The held-back rows were measured before any fix. Three mistakes seen there were then
corrected: Sysmon opening processes, the directory service writing its own database,
and store app registration. The server then gave
2 high, 22 medium and 9 low leads. Detection totals did not change. Sigma rules
added 43 medium or high leads on the Windows 7 machine.

**Linux.** On the four audit logs (15,937 usable records, 2.9 s) Rootline gave 25
leads in 16 stories. The five strongest hold the terminal opened through a script,
the encryption run, deleted data and backups, reading of the password file and a
private key, the guessed login and the downloaded script. One of the five is the
operators stopping their own network sensor. RL52, RL54 and RL56 were written or
changed after seeing this case, so it is an example and not a test.

**Reader.** Records were compared field by field with the output of Windows itself:
559 of 559 PowerShell, 6,000 of 6,000 Defender and 1,500 of 1,500 Application
records were the same. The clean machines gave no damaged records.

**Speed.** Four-core desktop, Python 3.14. An 800 MB Sysmon log with 749,437 records
was read in 67 s and checked in 14 s, using 2.6 GB of memory. Sigma rules are much
slower, about 1,000 records a second with 2,751 rules.

**Hostile files.** 400 randomly damaged logs are read in the tests without a crash.
Templates that call each other are stopped after 50,000 parts. Long command lines
and scripts are cut into pieces before the checks, so text made to be slow costs
seconds. A script longer than 50,000 letters is checked only at its start.

**Known gaps.** A held-out attack has about an even chance of being missed without
Sigma rules. Tools renamed and changed to avoid known words are missed. Checks see
only what was logged. macOS logs are not read.

## Older replay results, versions 0.2 to 0.4

No external raw logs or credentials are bundled. Dataset labels do not provide
independent per-event verdicts for the four rules. The following are coverage
checks. SHA-256 values identify the exact extracts used.

* [Splunk attack_data](https://github.com/splunk/attack_data/blob/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/attack_techniques/T1552.004/certutil_exe_certificate_extraction/certutil_exe_certificate_extraction.raw)
  first 100 lines, XML. All 20 Sysmon starts and 20 Security 4688 records were
  parsed. With only one source, v0.2 skipped 20 records. Initially treating both
  as independent produced 32 certificate references. Matching probable duplicate
  observations produced 16 leads, each retaining both event ordinals. No recorded
  parent start was available. These are bundle references, not 16 confirmed thefts.
  Digest 81269d4ba34b05b6de2688a0b95607e987e2eb5d4d3baa884ba9181d01816b30.
* [Splunk security_content](https://github.com/splunk/security_content/blob/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/data_sources/sysmon_for_linux_eventid_11.yml)
  one Linux Event XML element. One write, no lead, no inferred process start.
  Digest 013a99ae2cf6817b8aa8c09e41fcb227db52b4ccf6d53de612637bf7aa421fb1.
* [Loghub OpenSSH](https://github.com/logpai/loghub/blob/master/OpenSSH/OpenSSH_2k.log)
  2,000 lines. 519 authentication records accepted, 1,481 other lines skipped.
  No matching failure-to-success sequence. Two compressed repeat summaries were excluded by 0.3. Version 0.4 counts them.
  Replay used --year 2020 --offset=+0000 as explicit placeholders for the undated
  source. Absolute dates cannot be inferred. Digest
  1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f.

## Detector stress cases

Run python3 evaluate.py. The evaluator asks whether the named rule fired for
each authored scenario. The intended outcome is assigned by the scenario author.
This deliberately includes workflows which look alike but have different business
authorization. Seven true positives, six true negatives, four false positives and
three false negatives across 20 scenarios. FPR = 4/10. FNR = 3/10.
These figures are neither production estimates nor an independent holdout.
See evaluation.txt for every scenario. In particular the engine cannot see
authorization, first-try stolen credentials or transfers outside its window.
It is unsuitable for automated blocking or declaring hosts clean.

## Performance and endpoint coverage

Linux x86-64, CPython 3.12.16, single process, generated SSH input.
Four failures then one success per unique user. Fresh process per run.
Times exclude fixture generation. Memory is process high-water RSS.

| Input | Leads | Parse + rules | Peak RSS |
|---|---:|---:|---:|
| 100,000 | 20,000 | 4.27 s | 160 MiB |
| 250,000 | 50,000 | 10.40 s | 375 MiB |

A separate 100,000-record run generated 27,142,109 bytes of HTML in 1.44 s
after parsing and detection. Peak RSS including generation was 305 MiB.
This measures serialization, not browser rendering or EVTX throughput. See
benchmark.txt. Times vary with load. No Raspberry Pi performance claim.

Live Linux procfs verified a child launched by the test harness and its current
parent. An additional shell snapshot was collected. No external endpoint data
was retrieved. Printing and downloads from the report remain unverified.
The replay and speed figures above were measured with 0.3.

## Changes in 0.7

* Reads Windows events saved as JSON by Winlogbeat, NXLog, evtx_dump, Velociraptor
  and Azure Monitor.
* Records that an export wrote without a template were counted as damaged. Fixed.
* 20 more checks: directory changes, fake domain controllers, certificate rights,
  database audit, mail server add-ons, name server settings, taken over sessions.
* Compare a case with logs known to be good.
* Activity that moves between machines becomes one story.
* A lead for many small oddities in one process tree.
* Sigma rules several times faster.
* The report page understands searches and can count.

## Changes in 0.6

* Searches with counting, rarity, process trees, time windows and gaps, and 27
  ready-made ones. Results can be saved for a spreadsheet.
* Your own list of addresses, domains, hashes and file names.
* About twice as many checks, and some that look at many records together, such as
  one account reaching many machines or many files getting a new ending.
* Reads web server logs, sudo, su, cron and account changes, and more Windows logs.
* Optional Rust reader for large logs.
* An element holding one empty text was counted as damage. Fixed.

## Changes in 0.5

* Reads .evtx on any system without PowerShell, Linux audit logs, several files and folders.
* Follows processes in Security 4688 and audit logs, not only in Sysmon.
* More checks with level and technique, stories, Sigma rules, notes about the log itself.
* The report shows a time strip and stories.
* Some Sysmon versions write the time in another style. Those records were skipped
  as damaged in an early 0.5 build. Found with the clean Windows 10 log.

## Changes in 0.4

* A crafted user name could replace the recorded SSH source address. Fixed.
* A crafted user name containing an XML tag could stop a log from loading. Fixed.
* A local program could pose as sshd in journal input. Records are now checked
  against the program name recorded by journald.
* Repeat summaries are counted, undecodable bytes no longer reject a text log,
  and sshd-auth messages are read.
* Reports are created readable by the current user only on Linux.
* The launcher works through a symbolic link. Debian packaging files added.

The release should be treated as a research preview.
