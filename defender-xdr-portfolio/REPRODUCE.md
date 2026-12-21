# Reproduction and publication guide

## Run the synthetic analysis

From the repository root, run `python tools/build_demo.py`. Optionally install matplotlib for regenerating the two figures. The script never connects to a remote system or performs endpoint actions. It overwrites the project fixture CSVs and generated evidence files deterministically (PNG hashes may vary by renderer/version).

Source records: 3 file + 5 process + 5 network + 2 registry = 15. The local analysis filters exactly one candidate, then joins the file via endpoint/hash/path plus a 15-minute time bound. The process is correlated with network and registry rows using endpoint, PID and creation timestamp. Expected report IDs: 101, 202, 302, 304, 401. IDs 303 and 305 simulate traps (same PID on a different device and a reused PID on the same device). The Python assertions ensure neither is attributed erroneously.

Verify SHA-256 manifest from the repository root on Linux:
```bash
sha256sum -c evidence/SHA256SUMS.txt
```
The manifest covers original generated CSVs, validation JSON and images, not the report. Hashes establish file integrity, not real-world authenticity.

## Test KQL in an authorized, separate environment

The CSVs are a small synthetic subset of the public Defender schema. They are not automatically ingested in Advanced Hunting. The Python workflow is a local analogue, not a KQL engine. The KQL examples use relative lookback periods for live telemetry; the offline dataset uses a fixed fictional date. Only in your own test tenant, confirm table availability and field names in the schema viewer, scope to your devices, run the hunts, inspect output and record the actual results. Do not run malware or simulate harmful registry/network activity to obtain screenshots. Use approved Microsoft public training labs or benign, documented tests.

For an independent lab, capture your OWN allowed screenshots:
1. Device inventory / sensor status (hide identity, tenant and hardware details).
2. Advanced Hunting query with a benign or authorized test result.
3. Process or file correlation with timestamps (hide names, real IPs and paths).
4. Candidate detection validation (observe-only; record false positives).
5. Action center evidence only after authorized actions in YOUR tenant, with status and rationale.

No screenshot from a credential assessment should be published, even redacted. Do not include assessment instructions, answers, tenant names, screenshots, scripts, raw exports, or assessment-derived details. Safe evidence elsewhere: share only properly authorized non-confidential records; sanitize identifiers and public-network addresses, token strings, enrollment links, URLs, emails, account SID, hardware ID, MAC, device IDs, cookies and tenant IDs. Check visible pixels, labels and metadata; use opaque redactions and export a flattened copy; visually verify. Never place raw files in Git: rewriting a commit is not a guarantee of deletion.

## GitHub publication
- Review both READMEs and the report; retain the explicit synthetic provenance and AI-assisted draft disclosure.
- Create a separate repository, e.g. `defender-xdr-threat-investigation`, or add this folder as a distinct project inside your portfolio.
- Upload this directory's contents (not the outer ZIP). Commit after reviewing files.
- If you repeat the investigation personally, update evidence and provenance with actual actions, results and dates. Do not claim verification, real EDR execution, credential award or incident response that has not occurred.
- Once earned, add the official share/verification link of your credential separately.

## Suggested recruiter discussion
- Why PID alone is not a safe correlation key.
- Why successful egress is not proof of C2 or exfiltration.
- How to distinguish a legitimate updater from a suspicious executable.
- How to tune and test a detection before automated actions.
- How to preserve evidence before authorized containment.
