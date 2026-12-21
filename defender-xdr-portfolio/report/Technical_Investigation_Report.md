# Technical Investigation Report
## DEMO-IR-001 | Suspicious downloaded executable and persistence indicators

**Report type:** Independent synthetic SOC demonstration  
**Case date:** 15 January 2026 (fictional) · **Time standard:** UTC  
**Status:** Analysis reproduced locally; response recommended only  
**Classification:** Suspicious behavior in a synthetic scenario · **Priority:** High  
**Analytical confidence:** High for observed correlations; limited for inferred attacker intent

> Provenance: all observations below refer to generated CSV fixtures. The Python analysis was executed and verified locally. KQL templates were drafted from public Defender schema documentation but not run in a live Defender tenant. No live endpoint, threat, account, credential result or production response is represented. Original project drafted with AI assistance for portfolio review.

## 1. Executive summary
An executable named `document-viewer-update.exe` appears in a fictional workstation's Downloads folder. A later process-creation record shows Explorer launching the same image. The process instance is associated with two successful outbound connections and a Run-key value referring to its path. That combination justifies elevated triage in the synthetic case. It does not establish actual malware, attacker intent, initial-access method, data loss, or successful persistence after reboot.

One of five process events matched the initial filter. Correlation linked one download event, one process event, two network events and one registry event. Two misleading records with the same PID were rejected using a compound process identity. All addresses are reserved for documentation and hashes are generated placeholders. No blocking, isolation, account disablement, registry changes or live response actions occurred.

## 2. Scope and methodology
| Scope | Description |
|---|---|
| Target | DEMO-WS-07 (fictional), demo.user |
| Controls | DEMO-WS-12, and a later reused process ID on the first endpoint |
| Source data | DeviceFileEvents (3), DeviceProcessEvents (5), DeviceNetworkEvents (5), DeviceRegistryEvents (2) |
| Data acquisition | Deterministic local fixtures; no live export |
| Correlation | Device + SHA1 + path + bounded time (file); DeviceId + ProcessId + ProcessCreationTime (process-linked actions) |
| Analysis | Python executed locally; equivalent KQL hunt templates supplied separately |
| Limitations | Small constructed dataset; no binary, signatures, packet contents, reputation data, email or authentication evidence |

## 3. Timeline (UTC)
| Time | Report ID | Observation | Evidence |
|---|---|---|---|
| 09:00:10 | 101 | Browser-created executable in Downloads | E01 |
| 09:02:00 | 202 | Explorer launches the executable, PID 4512 | E02 |
| 09:02:05 | 302 | Successful outbound connection to 203.0.113.42:443 | E03 |
| 09:02:17 | 401 | Run-key value refers to the executable | E04 |
| 09:04:00 | 304 | Second connection from same process instance | E03 |

![Timeline extracted from fictional records](../evidence/E06_timeline.png)

## 4. Findings
**F01 — File provenance.** In E01 the file creation record includes a fictional origin URL, a placeholder hash, a browser initiating process and the complete path. E02 matches the same device, hash and normalized path, within 110 seconds. This supports file-to-execution correlation, not confirmation of a real download or malware verdict.

**F02 — Process lineage.** E02 shows Explorer starting the candidate under demo.user. The observed event supports execution from a user-writable path; telemetry alone cannot prove the user's actual intent, that the executable was unsigned, or that it was delivered through phishing. The candidate process is identified by the tuple (DEMO-WS-07, 4512, 09:02:00 UTC).

**F03 — Outbound network activity.** E03 links two successful connection records to that exact process instance. This supports the observation of outbound communications in the fixture. It provides no evidence about application-layer content, command and control, exfiltration, or endpoint compromise. 203.0.113.42 is a documentation address, not a real malicious IOC.

**F04 — Possible persistence.** E04 contains a Run-key value set by the same process instance and referring to its executable. This is consistent with an autostart mechanism. There is no reboot/logon evidence to establish successful later execution. Legitimate updaters can also use autostart entries; approval context matters.

**F05 — Correlation controls.** Network rows 303 and 305 use the same PID but belong to another machine and to a later process instance respectively. A PID-only join would be unreliable. Both are excluded by the compound identity. The local assertions passed. No measured production detection accuracy is claimed.

![Evidence correlation results](../evidence/E07_correlation.png)

## 5. Indicators / entities (fictional)
| Entity | Value | Interpretation |
|---|---|---|
| Device | DEMO-WS-07 | Demo target |
| Account | demo.user | Fictional context |
| Image | document-viewer-update.exe | Candidate, not malware confirmed |
| PID | 4512, creation 09:02:00 UTC | Identity only with machine/start time |
| Remote endpoint | 203.0.113.42:443 | Reserved address; do not block |
| SHA1 | See E01 and E02 | Generated placeholder; do not submit to threat intel |
| Registry | Run value referring to candidate | Persistence hypothesis |

## 6. MITRE ATT&CK mapping
| Technique | Confidence | Rationale |
|---|---|---|
| T1204.002 - User Execution: Malicious File | Hypothesis | Explorer launches downloaded executable; maliciousness and user intent are not established. |
| T1547.001 - Registry Run Keys / Startup Folder | Behavior consistent | Run-key value recorded; successful later execution unverified. |
| C2 / exfiltration | Not mapped | Network events alone provide insufficient support. |

MITRE links: [T1204.002](https://attack.mitre.org/techniques/T1204/002/) · [T1547.001](https://attack.mitre.org/techniques/T1547/001/).

## 7. Incident response recommendation
This is a response proposal for a similar authorized real incident; **none of these actions were taken**.

1. **Triage / scope:** verify host ownership, activity approval and expected software inventory; obtain file signature, hash, path and trusted reputation. Query adjacent hosts for the validated indicators.
2. **Preserve evidence:** export original telemetry via approved procedures, identify acquisition time, source, collector and hashes, and preserve originals with restricted access. Request an investigation package if permitted and appropriate.
3. **Escalate:** notify SOC L2 / incident response lead, maintain a timeline and obtain authorization for changes.
4. **Contain:** if corroborated risk warrants it, isolate only the affected device with approval, confirm action status and document business impact. Avoid blocking reserved/demo addresses or a legitimate updater. Reset credentials only when identity evidence supports it.
5. **Eradicate / recover:** after analysis and approval, remove verified malicious artifacts and persistence, restore trusted software and validate the device before releasing it. Confirm monitoring and business function.
6. **Detection engineering:** test the candidate KQL rule in observe-only mode; tune against known software distribution, validate the original event columns, monitor noise, then consider response automation solely under policy and change control.

Closure criteria for a real case: authorized disposition recorded; evidence preserved; verified threat scope and impact; approved response complete with success evidence; follow-up assigned. The synthetic case is complete as an analysis exercise only.

## 8. Technical final conclusion
The independent fixture demonstrates how to correlate endpoint file, process, network and registry records. A high-confidence relationship exists between the fictional download, its execution, two subsequent network connections and a configured autostart reference. The primary finding is suspicious endpoint behavior requiring contextual verification and escalation, not confirmed malicious software or confirmed compromise. No claim about data exfiltration, C2, account compromise, or persistence execution is supported.

The local validation passed all expected correlation and negative-control assertions, including a reused PID and cross-device PID collision. The KQL templates remain untested in a real Defender environment. Future work: reproduce these analytical steps on authorized non-assessment data, quantify noise, validate detection hits in Defender, collect approved evidence, and track response outcomes.

## 9. Evidence and references
See [evidence register](../evidence/README.md), [validation output](../evidence/validation.json), [manifest](../evidence/SHA256SUMS.txt), [KQL files](../queries/), and [public references](../REFERENCES.md).
