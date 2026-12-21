# Endpoint Threat Investigation | Microsoft Defender XDR & KQL

**Independent SOC portfolio demonstration · DEMO-IR-001**

A reproducible, fictional case study of a suspicious downloaded executable, unusual outbound connections and a possible persistence mechanism.

> **Evidence provenance:** All telemetry, identifiers, file names, hashes and addresses were created for this project. CSV analysis and assertions were executed locally with Python. KQL templates were not executed against a live Defender tenant. Figures are generated from synthetic data, not portal screenshots. No malware was executed. The draft was prepared with AI assistance and is not evidence of independent production work or a Microsoft credential.

## Project files

[Download the complete portfolio (ZIP)](Defender_XDR_SOC_Portfolio.zip)

The archive includes the technical investigation report (PDF and Markdown), English and Portuguese documentation, four synthetic telemetry tables, five KQL templates, evidence CSVs, generated charts, SHA-256 manifest and a reproducible Python script.

## Investigation at a glance

| Scope | Outcome |
|---|---|
| Data reviewed | 15 synthetic events across four Defender-style tables |
| Evidence linked | 5 events: file creation, process creation, two network events, one registry event |
| Validation | Local assertions, including two misleading PID matches |
| Response | Proposed escalation, containment and evidence preservation; not executed |

## Analyst workflow

Correlate file creation and process execution using device, hash, path and a bounded time window. Correlate network and registry actions using device, process ID and process creation time. Evaluate alternative explanations, document evidence gaps, map applicable behavior to MITRE ATT&CK and recommend appropriate response actions.

## Reproduce locally

Extract the archive and run `python tools/build_demo.py` from the extracted project directory. Python 3.10+ is sufficient for CSV analysis; Matplotlib is optional for charts.

## Skills

Endpoint telemetry analysis · KQL query design · evidence correlation · network triage · persistence investigation · MITRE ATT&CK · incident reporting · response planning.

This independent synthetic demonstration does not include confidential assessment screenshots, instructions, credentials or real endpoint exports. Demo indicators must not be used as a real blocklist.
