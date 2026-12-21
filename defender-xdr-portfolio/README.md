# Endpoint Threat Investigation | Microsoft Defender XDR & KQL

**Independent SOC portfolio demonstration · DEMO-IR-001**

A reproducible, fictional case study of a suspicious downloaded executable, unusual outbound connections and a possible persistence mechanism. It demonstrates a Defender XDR–oriented investigation workflow without exposing confidential assessment content, corporate telemetry or real credentials.

> **Evidence provenance:** All telemetry, identifiers, file names, hashes and addresses in the demonstration were created for this project. The CSV analysis and its assertions were executed locally with Python. The KQL files are original, schema-oriented templates for Microsoft Defender Advanced Hunting; they were **not** executed against a live Defender tenant. The figures are generated from the dataset, not screenshots of Defender. No malware was executed. The draft was prepared with AI assistance and is not evidence of independent production work or a Microsoft credential.

**[Read the technical investigation report](report/Technical_Investigation_Report.md)** · **[PDF version](report/Technical_Investigation_Report.pdf)** · **[Português](README.pt-BR.md)**

## Investigation at a glance

| Scope | Outcome |
|---|---|
| Data reviewed | 15 synthetic events across four Defender-style tables |
| Candidate execution | 1 suspicious executable launched from Downloads |
| Evidence linked | 5 events: file creation, process creation, two network events, one registry event |
| Analytical verdict | High-confidence suspicious behavior in the synthetic scenario |
| Severity recommendation | High triage priority; no real-world impact asserted |
| Response | Proposed escalation, containment and evidence preservation; not executed |
| Validation | Local assertions passed, including two misleading PID matches |

![Timeline derived from the synthetic telemetry](evidence/E06_timeline.png)

## Analyst workflow

1. Establish scope and provenance. Identify the affected endpoint and a candidate execution without assuming malicious intent.
2. Correlate file creation with process execution using device, hash, path and a bounded time window.
3. Correlate network and registry actions by **device + process ID + process creation time**. Avoid attributing another endpoint's activity or a recycled process ID.
4. Evaluate alternatives: legitimate application updates, unmatched telemetry, user-authorized changes and unknown destination reputation.
5. Map applicable behavior to MITRE ATT&CK with stated confidence; record gaps. Recommend evidence collection and escalation before destructive actions.

![Correlation summary from the synthetic tables](evidence/E07_correlation.png)

## Repository guide

| Path | Purpose |
|---|---|
| [Technical report](report/Technical_Investigation_Report.md) | Executive summary, evidence, scope, findings, MITRE mapping, response plan and limitations |
| [data/](data/) | Original fictional Defender-style CSV tables |
| [queries/](queries/) | Original KQL hunt and candidate detection templates |
| [evidence/](evidence/) | Auditable filtered CSVs, event timeline, figures, validation JSON and SHA-256 manifest |
| [tools/build_demo.py](tools/build_demo.py) | Deterministic fixture creation, correlation, controls and visual generation |
| [REPRODUCE.md](REPRODUCE.md) | Local execution and safe independent lab reproduction |
| [REFERENCES.md](REFERENCES.md) | Official public technical sources |

## Reproduce locally

Python 3.10+ is sufficient for the CSV analysis. Matplotlib is optional for PNG generation.

```bash
python tools/build_demo.py
```

The script only creates local fixture and evidence files. It makes no network connections and does not modify Windows settings. The expected output is 15 records, one candidate process and five correlated events. See [validation.json](evidence/validation.json) and [REPRODUCE.md](REPRODUCE.md).

## Skills demonstrated by the project

Endpoint telemetry analysis · KQL query design · process lineage · evidence correlation · network triage · persistence investigation · hypothesis testing · MITRE ATT&CK · incident reporting · response planning.

**Author review before publishing:** verify the contents, rerun the script and reproduce the workflow in your own authorized lab if you want to describe it as personally performed in Defender. Do not add assessment screenshots, task instructions, tenant information, actual credentials or confidential records. Credential verification, when earned, should be shared through the official Microsoft Learn profile.

