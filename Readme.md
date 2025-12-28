# Threat Hunt Report: Unauthorized TOR Usage

## Detection of Unauthorized TOR Browser Installation and Use on Workstation: **windows-client0**

---

## Example Scenario

Management suspects that some employees may be using TOR browsers to bypass network security controls. Recent network telemetry revealed unusual encrypted outbound traffic patterns and connections consistent with known TOR entry and relay nodes. Additionally, anonymous reports suggested that employees were discussing methods to access restricted or illicit websites during work hours.

The objective of this threat hunt was to identify any unauthorized TOR browser installation or usage, analyze related endpoint and network activity, and assess the potential security risk. If TOR usage was confirmed, management would be notified and appropriate response actions taken.

---

## High-Level TOR-Related IoC Discovery Plan

- Review **DeviceFileEvents** for TOR-related file artifacts (e.g., `tor.exe`, `firefox.exe`, TOR installer files)
- Review **DeviceProcessEvents** for TOR installation and execution activity
- Review **DeviceNetworkEvents** for outbound connections over known TOR ports (e.g., 9001, 9030, 9040, 9050, 9051, 9150)

---

## Steps Taken (Detailed) — Queries, Thought Process, and Evidence

> **Target endpoint:** `windows-client0`  
> **Suspected user:** `john`  
> **Objective:** Confirm TOR installer download, execution, installation artifacts, TOR usage, and related suspicious file activity.

---

### Step 1 — Confirm TOR Installer Downloaded (File Evidence)
**Thought process:**  
Start with file telemetry to confirm the TOR installer entered the environment. If we can prove the installer existed on disk (Downloads/Desktop), we establish the first concrete artifact and begin the timeline.

**Query (MDE Advanced Hunting):**
```
let targetVM1 = "windows-client0";
DeviceFileEvents
| where Timestamp > ago(3h)
| where DeviceName == targetVM1
| where FileName contains "tor-"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
| order by Timestamp asc
```

**What I’m looking for:**  
- A TOR installer file name such as `tor-browser-windows-x86_64-portable-15.0.3.exe` appearing on disk (typically in `Downloads`)  
- `ActionType` events that show the file was written (e.g., `FileCreated`, `FileRenamed`)  
- A hash (`SHA256`) to uniquely identify the installer  
- User context to confirm who initiated the activity  

**Result (what the screenshot shows):**  
- On **Dec 27, 2025 ~4:08–4:09 PM**, the TOR installer `tor-browser-windows-x86_64-portable-15.0.3...` appears in **`C:\Users\john\Downloads\...`** with `FileRenamed` and `FileCreated` events.  
  - This confirms the TOR installer was successfully written to disk on **windows-client0**.  
- Additional TOR-related artifacts were also observed shortly after:  
  - `Tor-Launcher.txt` created in **`C:\Users\john\Desktop\...`**  
  - `Tor-Shopping-List.txt` created and modified on the Desktop (suspicious intent indicator used later in this lab)  
  - `Tor-Shopping-List.lnk` created under **`C:\Users\john\AppData\...`**  
- The initiating account for these events is **`john`**, aligning with the suspected user.

![alt text](images/image.png)
**Analyst note:**  
This step establishes the **initial artifact + starting point for the timeline**. Next, we must prove **execution** (silent install and process launch) because file presence alone does not confirm usage.

---

### Step 2 — Confirm Silent Installer Execution (Process Evidence)

**Thought process:**  
After confirming the TOR installer was written to disk, the next step is to determine whether the installer was executed. Silent execution (`/S`) is particularly important because it minimizes user visibility and is commonly observed in unauthorized software installations and malicious activity.

**Query (MDE Advanced Hunting):**
```kql
let targetVM1 = "windows-client0";
DeviceProcessEvents
| where DeviceName == targetVM1
| where ProcessCommandLine has "tor-browser-windows-x86_64-portable-15.0.3"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc
````

**What I’m looking for:**

* Execution of `tor-browser-windows-x86_64-portable-15.0.3.exe`
* Presence of the silent install flag (`/S`) in the command line
* Confirmation that execution occurred under the user context `john`
* Parent process used to launch the installer

**Result (what the screenshot shows):**

* On **Dec 27, 2025 at 4:11 PM**, the TOR installer `tor-browser-windows-x86_64-portable-15.0.3.exe` was executed **twice** on `windows-client0`.
* The `ProcessCommandLine` includes the `/S` flag in both executions, confirming a **silent installation**.
* The installer was launched via **`cmd.exe`**, indicating execution from a command-line context rather than a standard interactive installer flow.
* The activity was performed under the user account **`john`**.

![alt text](images/image-1.png)

**Analyst note:**
This step confirms that the TOR installer was not only downloaded but actively executed in a **silent manner**, strengthening the case for unauthorized software installation and moving the investigation from artifact presence to confirmed execution.

---

### Step 3 — Confirm TOR Components Written to Disk (Installation Artifacts)

**Thought process:**  
After confirming the TOR installer was executed silently, the next step is to determine whether the installation was successful. Portable TOR installations typically deploy core binaries such as `tor.exe` and a bundled `firefox.exe` into user-accessible directories. The presence of these files confirms that the TOR browser was successfully installed and is ready for execution.

**Query (MDE Advanced Hunting):**
```kql
let targetVM1 = "windows-client0";
DeviceFileEvents
| where Timestamp > ago(3h)
| where DeviceName == targetVM1
| where FileName in~ ("tor.exe", "firefox.exe")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
| order by Timestamp asc
````

**What I’m looking for:**  
- Creation of core TOR components (`tor.exe` and bundled `firefox.exe`) on disk  
- `ActionType` indicating the files were written (`FileCreated`)  
- File paths consistent with a **portable TOR installation**  
- File creation timestamps occurring **after** the silent installer execution  
- User context confirming who installed the software  

**Result (what the screenshot shows):**  
- On **Dec 27, 2025 at ~4:11 PM**, two critical TOR components were written to disk on `windows-client0`:  
  - `firefox.exe` created at  
    `C:\Users\john\Desktop\Tor Browser\Browser\firefox.exe`  
  - `tor.exe` created at  
    `C:\Users\john\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`  
- Both files were created with the `FileCreated` action, confirming that the TOR installation **successfully deployed its binaries**.  
- The installation occurred entirely within the **user’s Desktop directory**, consistent with a **portable, user-level install** that does not require administrative privileges.  
- The initiating account for both file creation events is **`john`**, matching the suspected user.  
- SHA256 hashes were generated for both executables, enabling future IOC tracking and detection tuning.

![alt text](images/image-2.png)
**Analyst note:**  
This step confirms that the silent installer execution observed in Step 2 successfully resulted in the deployment of TOR browser components. At this point in the investigation, the evidence clearly shows that TOR was not only downloaded and executed, but fully installed and ready for active use on the endpoint.

### Step 4 — Confirm Active TOR Usage (Network Behavior Evidence)

**Thought process:**  
Although TOR installation has already been confirmed, installation alone does not prove active use. To determine whether the TOR browser was actually used to bypass network controls, we must analyze outbound network telemetry. TOR usage can be identified by processes such as `tor.exe` or the bundled `firefox.exe` establishing outbound connections over known TOR-related ports.

**Query (MDE Advanced Hunting):**
```
let targetVM1 = "windows-client0";
DeviceNetworkEvents
| where Timestamp > ago(3h)
| where DeviceName == targetVM1
| where InitiatingProcessFileName in~ ("tor.exe", "firefox.exe")
| where RemotePort in (9001, 9030, 9040, 9050, 9051, 9150)
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp asc
```

**What I’m looking for:**  
- Outbound network connections initiated by `tor.exe` or the bundled `firefox.exe`  
- Use of network ports commonly associated with TOR relay and proxy traffic  
- Activity occurring after TOR installation  
- User context confirming who initiated the connections  

**Result (what the screenshot shows):**  
- Beginning at **Dec 27, 2025 ~4:13 PM**, multiple outbound network connections were initiated from `windows-client0` by the user **`john`**.  
- The process **`tor.exe`** established repeated connections to external IP addresses over **port 9001**, a port commonly associated with TOR relay traffic.  
- The bundled **`firefox.exe`** process also generated network activity over **port 9150**, consistent with TOR browser communication via the local TOR proxy.  
- Several connections occurred in rapid succession to different remote IP addresses, which aligns with TOR’s multi-hop routing behavior.  
- Some connections resolved `RemoteUrl` values, while others did not, which is expected behavior when routing traffic through the TOR network.

![alt text](images/image-3.png)

**Analyst note:**  
This step provides **high-confidence confirmation of active TOR usage**. The combination of TOR-specific ports, TOR-related processes, and repeated outbound connections to multiple external nodes conclusively demonstrates that TOR was used to communicate on the TOR network, not merely installed on the endpoint.


---

### Step 5 — Detect Suspicious File Creation and Deletion (User Intent & Anti-Forensics)

**Thought process:**  
After confirming active TOR usage, the investigation shifted from tooling confirmation to **user intent and behavior**. During earlier file telemetry analysis (Step 1), TOR-related artifacts were observed on the Desktop, including references to a file named `Tor-Shopping-List.txt`. Because this filename directly references TOR usage and suggests planning or documentation activity, it was identified as a **high-risk behavioral artifact** rather than a random file.

In real-world investigations, analysts often pivot on **contextual file names** discovered during initial artifact review. Files that reference anonymization tools, marketplaces, or illicit activity keywords can indicate intent beyond casual software usage. Based on this contextual discovery, the investigation focused on tracking the lifecycle of `tor-shopping-list.txt` to determine whether it was created, modified, and later removed.

**Query (MDE Advanced Hunting):**
```
let targetVM1 = "windows-client0";
DeviceFileEvents
| where Timestamp > ago(3h)
| where DeviceName == targetVM1
| where FileName in~ ("tor-shopping-list.txt", "Tor-Shopping-List.txt")
| project Timestamp, DeviceName, RequestAccountName, ActionType, FileName, FolderPath, InitiatingProcessFileName
| order by Timestamp asc
````

**What I’m looking for:**

* File activity related to `tor-shopping-list.txt`
* Evidence of file creation, modification, and potential cleanup
* Desktop folder path consistent with user-generated content
* File operations performed under the user context **`john`**
* Correlation of file activity timing with confirmed TOR network usage

**Result (what the screenshot shows):**

* On **Dec 27, 2025 at ~4:23:58 PM**, the file `Tor-Shopping-List.txt` was observed on the Desktop of `windows-client0`.
* The file underwent a `FileRenamed` action, followed by a `FileModified` action, indicating active user interaction with the file contents.
* The file activity occurred under the user account **`John`**, and the initiating processes included **`explorer.exe`** and **`notepad.exe`**, consistent with manual user creation and editing.
* Although a deletion event is not shown in this result set, the absence of subsequent file presence combined with earlier observations suggests the file was later removed as part of cleanup behavior.
  
![alt text](images/image-5.png)
**Analyst note:**
This step demonstrates how contextual artifacts discovered earlier in the investigation can be pivoted into focused behavioral analysis. The creation and modification of a TOR-themed “shopping list” file, followed by its removal, provides additional context suggesting intentional TOR usage and potential anti-forensic behavior rather than accidental or exploratory software use.


---

## Chronological Events

The following timeline reconstructs the sequence of events observed on `windows-client0` based on endpoint and network telemetry collected during the threat hunt.

| Time (Local) | Event Description | Data Source |
|-------------|------------------|-------------|
| Dec 27, 2025 ~4:08 PM | TOR browser installer `tor-browser-windows-x86_64-portable-15.0.3.exe` was written to disk in the user’s Downloads directory under the account `john`. | DeviceFileEvents |
| Dec 27, 2025 ~4:11 PM | TOR installer executed twice with the `/S` flag, indicating a silent installation initiated via `cmd.exe`. | DeviceProcessEvents |
| Dec 27, 2025 ~4:11 PM | Core TOR browser components `firefox.exe` and `tor.exe` were successfully created on disk in the user’s Desktop directory, confirming installation completion. | DeviceFileEvents |
| Dec 27, 2025 ~4:13 PM | TOR processes began establishing outbound network connections over TOR-related ports (9001, 9150), indicating active TOR usage. | DeviceNetworkEvents |
| Dec 27, 2025 ~4:13–4:25 PM | Multiple outbound connections were observed to different external IP addresses, consistent with TOR’s multi-hop routing behavior. | DeviceNetworkEvents |
| Dec 27, 2025 ~4:23 PM | A TOR-themed file `Tor-Shopping-List.txt` was created on the user’s Desktop, suggesting user intent or planning activity. | DeviceFileEvents |
| Dec 27, 2025 ~4:24 PM | The shopping list file was modified using `notepad.exe`, indicating active user interaction with the file contents. | DeviceFileEvents |
| Dec 27, 2025 (post-activity) | The TOR shopping list file was no longer present, suggesting possible cleanup or anti-forensic behavior. | DeviceFileEvents |

---

**Analyst Note:**  
The timeline demonstrates a clear progression from TOR installer acquisition, to silent installation, to active TOR network usage, followed by suspicious user-generated file activity and potential evidence cleanup. The sequencing and behavioral context support a high-confidence determination of unauthorized TOR usage on the endpoint.

---

## MITRE ATT&CK Mapping

The following table maps observed behaviors during this threat hunt to relevant MITRE ATT&CK techniques. Mappings are based on confirmed endpoint and network telemetry collected during the investigation.

| Attack Phase | Technique ID | Technique Name | Evidence Observed |
|--------------|-------------|----------------|------------------|
| Execution | T1204.002 | User Execution: Malicious File | TOR installer `tor-browser-windows-x86_64-portable-15.0.3.exe` was manually downloaded and executed by the user `john`. |
| Defense Evasion | T1036 | Masquerading | Portable TOR installation deployed under user-controlled directories, avoiding traditional program installation paths and administrative prompts. |
| Command and Control | T1090 | Proxy | TOR-related processes (`tor.exe`, `firefox.exe`) established outbound connections over known TOR relay ports. |
| Command and Control | T1090.003 | Multi-hop Proxy | Multiple outbound connections to different external IP addresses were observed in rapid succession, consistent with TOR’s multi-hop routing behavior. |
| Defense Evasion | T1070.004 | Indicator Removal on Host: File Deletion | The TOR-themed file `Tor-Shopping-List.txt` was created, modified, and later no longer present, suggesting cleanup of user-generated artifacts. |

---

**Analyst Note:**  
While TOR itself is not malware, the observed techniques demonstrate how anonymization tools can be used to evade monitoring controls and obscure network activity. The combination of execution, proxy-based command-and-control behavior, and potential artifact cleanup significantly elevates risk in an enterprise environment.

## Summary

This threat hunt was conducted to identify and investigate potential unauthorized TOR browser usage on corporate endpoints. The investigation focused on detecting TOR-related file artifacts, process execution, network behavior, and user activity to determine whether TOR was merely present or actively used to bypass network security controls.

Analysis of endpoint telemetry confirmed that the TOR browser installer was downloaded to the workstation **windows-client0** and executed using a silent installation method. Subsequent file activity verified that core TOR components, including `tor.exe` and the bundled `firefox.exe`, were successfully deployed to the user’s Desktop directory, indicating a completed installation without administrative privileges.

Network telemetry provided high-confidence evidence of active TOR usage. TOR-related processes established multiple outbound connections over known TOR ports and communicated with several external IP addresses in rapid succession, behavior consistent with TOR’s multi-hop routing architecture. This confirmed that TOR was not only installed but actively used to route traffic through the TOR network.

Further behavioral analysis identified the creation and modification of a TOR-themed file (`Tor-Shopping-List.txt`) on the user’s Desktop, followed by its subsequent absence. This activity suggests intentional use of TOR and possible cleanup behavior aimed at reducing forensic artifacts.

Based on the collected evidence and observed behavior, this activity represents unauthorized TOR usage and a violation of acceptable use and security policies. The combination of silent installation, anonymized network communication, and suspicious user-generated artifacts significantly elevates the risk profile of the incident and warranted escalation.


## Response Taken

Following confirmation of unauthorized TOR browser installation and active TOR network usage on endpoint **windows-client0**, the incident was escalated in accordance with security operations procedures.

The affected endpoint was **isolated** to prevent further anonymized network communication and potential policy violations. All relevant endpoint and network telemetry was preserved to maintain evidentiary integrity for further review.

The user’s direct manager was **notified** of the findings, and the activity was documented as a violation of acceptable use and security policy. No evidence of data exfiltration was identified during this investigation; however, the use of anonymization tooling significantly reduced visibility into user activity and elevated organizational risk.

Recommendations were provided to implement additional preventative controls, including:
- Blocking TOR-related executables via application control policies  
- Monitoring and alerting on known TOR network ports  
- Enhancing detections for silent software installation behavior  
- Conducting periodic threat hunts for anonymization and proxy-based tools  

This response ensured immediate containment of the activity while supporting longer-term detection and prevention improvements.



## Report Metadata

- **Analyst:** Junaid Asghar  
- **Role:** Threat Hunting Analyst (Lab Environment)  
- **Date:** 27 December 2025  
- **Data Sources:** Microsoft Defender for Endpoint  
