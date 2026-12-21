# Endpoint Threat Investigation | Microsoft Defender XDR & KQL

**SOC / Blue Team portfolio · Independent synthetic case study (DEMO-IR-001)**

This repository presents an **independent, fictional investigation** built from synthetic Microsoft Defender–style telemetry. It demonstrates evidence correlation, analytical reasoning, KQL hunting design, and incident-response planning **without sharing confidential certification-assessment material**.

> **Evidence and limitations:** All events, entities, and indicators are synthetic. A local Python correlation script was executed and checked; the KQL templates have **not** been tested in a live Microsoft Defender tenant. No malicious payload was run, no actual incident was investigated, and no production response action occurred. Drafted with AI assistance and intended for author review.

## Explore the complete case

**[📖 Full investigation README](defender-xdr-portfolio/README.md)** · **[🇧🇷 Versão em português](defender-xdr-portfolio/README.pt-BR.md)**

**[📑 Technical Investigation Report](defender-xdr-portfolio/report/Technical_Investigation_Report.md)** · **[📄 Download/view PDF](defender-xdr-portfolio/report/Technical_Investigation_Report.pdf)**

![Synthetic incident timeline](defender-xdr-portfolio/evidence/E06_timeline.png)

![Synthetic endpoint event correlation](defender-xdr-portfolio/evidence/E07_correlation.png)

## What the investigation demonstrates

| Component | Demonstration |
| --- | --- |
| Evidence collection | 15 generated events across file, process, network and registry tables |
| Triage | A suspicious downloaded executable and its process lineage |
| Correlation | Five related events; two misleading process-ID matches excluded |
| Detection engineering | Five KQL templates for exploration and candidate detection |
| Incident response | Documented recommendations and evidence-handling considerations |
| Reproducibility | Deterministic Python fixture generation, validation JSON, SHA-256 hashes |

## Browse project files

| Folder / document | Purpose |
| --- | --- |
| [Technical report](defender-xdr-portfolio/report/Technical_Investigation_Report.md) | Investigation methodology, findings, ATT&CK mapping, technical conclusion |
| [KQL queries](defender-xdr-portfolio/queries/) | Advanced Hunting design examples; not deployed or live-tested |
| [Telemetry](defender-xdr-portfolio/data/) | Four synthetic Defender-style data tables |
| [Evidence](defender-xdr-portfolio/evidence/) | Filtered CSVs, visuals, validation and integrity manifest |
| [Python generation script](defender-xdr-portfolio/tools/build_demo.py) | Reproducible local analysis and fixtures |
| [Reproduction and safety guide](defender-xdr-portfolio/REPRODUCE.md) | How to reproduce safely and gather independent authorized evidence |
| [References](defender-xdr-portfolio/REFERENCES.md) | Public technical documentation |

**Local reproduction:** From the `defender-xdr-portfolio/` directory, run `python tools/build_demo.py` (Python 3.10+; Matplotlib is optional for generating plots).

## Skills highlighted

`SOC triage` · `Blue Team` · `KQL` · `Endpoint telemetry` · `Threat hunting` · `Evidence correlation` · `MITRE ATT&CK` · `Incident response` · `Technical reporting`

**Ethical publication note:** This is not a reproduction of any Microsoft assessment, a source of exam answers, or proof of a credential. Never upload screenshots, questions, lab exports, credentials, tenant identifiers or confidential materials from credential evaluations.
