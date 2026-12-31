# Rootline 0.4 · Engineering and validation notes

## What informed the design

| Reference | Applied here | Important difference |
|---|---|---|
| [Velociraptor artifacts](https://docs.velociraptor.app/docs/artifacts/) | Separate collection from investigation. Read native evidence or take a scoped Linux snapshot. | No fleet management or VQL. |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Keep rule identifiers alongside an ordered timeline and searchable records. | Four built-in heuristics, no Sigma engine. |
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
preserves available hashes and the source event. It lacks module-load analysis,
so the affected DLL could be invisible.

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

## Observed replay results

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
authorization. Six true positives, six true negatives, four false positives and
four false negatives across 20 scenarios. FPR = 4/10. FNR = 4/10.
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
was retrieved. Windows event XML was replayed on Linux. Native EVTX, PowerShell,
Windows UI, SSH transport, live journal and remote endpoints were not validated.
Node exercised search, filters, marking and a lineage jump with a small DOM
test double. Actual browser layout, downloads and printing remain unverified.
The replay and speed figures above were measured with 0.3.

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
