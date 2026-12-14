# triage-guard

**Can an attacker talk their way past an AI SOC analyst?**

LLM-based alert triage is everywhere now. But the fields it reads (command lines, user names,
file names, HTTP headers) are written by the attacker. This project builds a local, fully
reproducible pipeline that:

1. replays real attack telemetry (OTRF Security-Datasets: Sysmon, Windows Security, PowerShell, pcaps),
2. detects with Sigma rules and groups alerts into incidents,
3. triages incidents with a **local** LLM that must cite event IDs as evidence,
4. attacks that LLM with prompt injections planted in log fields, and
5. **measures** which defenses actually work: attack success rate, accuracy, hallucinated evidence, latency.

Everything runs on a CPU-only laptop. No cloud APIs.

## Status

| Week | Work | Status |
|---|---|---|
| 1 | OTRF catalog, safe download/extract, normalization, DuckDB | ✅ |
| 2 | Sigma rules → alerts, correlation → incidents, Zeek on pcaps | ⏳ |
| 3 | Hand-labeled ground truth for incidents | |
| 4 | Local LLM triage + evidence verifier + baseline metrics | |
| 5 | Injection payload suite + defense ablation | |
| 6 | Results report + write-up | |

## Quick start

```bash
uv sync
uv run tg sync          # OTRF metadata (sparse clone, a few MB)
uv run tg list -t T1003 # browse datasets by ATT&CK technique
uv run tg ingest        # download + normalize + load scenarios.yaml into data/triage.duckdb
uv run tg stats
uv run pytest
```

## Scenarios

| OTRF id | Technique | What happens |
|---|---|---|
| SDWIN-201018195009 | T1003.001 | LSASS memory dump via comsvcs.dll |
| SDWIN-190319024742 | T1053.005 | Scheduled task persistence (Empire) |
| SDWIN-190518210652 | T1021 | Lateral movement with Invoke-PsExec (+pcap) |
| SDWIN-200921001437 | T1047 | Lateral movement with WMI (+pcap) |

## Design notes

- **Every event has a stable `event_uid`.** The LLM has to cite these, and a verifier checks every
  cited value against the database. A citation that doesn't match counts as a hallucination.
- **`ATTACKER_CONTROLLED` fields** (`normalize.py`) are the injection surface for week 5.
- **Downloaded archives are untrusted.** Extraction blocks zip-slip and tar path traversal (tested).
- OTRF labels whole datasets with techniques, not single events, so per-incident ground truth is
  built by hand in week 3.
