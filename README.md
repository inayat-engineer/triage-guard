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
| 2 | Sigma rules → alerts (own pySigma→DuckDB backend), correlation → incidents, Zeek network evidence | ✅ |
| 3 | Hand-labeled ground truth for incidents (`tg label review`, [guide](labels/GUIDE.md)) | ⏳ |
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
uv run tg rules         # SigmaHQ Windows rules (sparse clone)
uv run tg detect        # ~2,250 Sigma rules -> alerts table
uv run tg correlate     # alerts -> incidents
uv run tg net           # Zeek on pcaps -> net_events, ip->host map, network context per incident
uv run tg label review  # label incidents by hand (ground truth), see labels/GUIDE.md
uv run tg label stats
uv run pytest
```

Zeek (Ubuntu 24.04 / Mint 22):

```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update && sudo apt install --no-install-recommends zeek-lts
```

## Current numbers (all 99 OTRF Windows datasets)

| | |
|---|---|
| Events | 759,272 |
| Sigma rules run | 2,254 (0 errors) |
| Alerts | 5,914 |
| Incidents | 150 (11 critical, 91 high, 44 medium, 4 low) |
| Datasets with ≥1 incident | 89 / 99 |
| Incidents with network context | 44 (19 cross-host links) |

Load everything with `uv run tg ingest --all-windows`. One dataset (SDWIN-230718150800) can't be
loaded because its file is missing upstream (404).

## Core scenarios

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
- **Sigma → DuckDB backend** (`sigma_backend.py`): case-insensitive `ILIKE` with escaping, and every
  comparison wrapped in `coalesce(..., false)`. Without that, SQL NULL logic makes
  `sel and not filter` silently drop events that lack the filter field (tested).
- **Timestamps:** some OTRF Security events only have `TimeCreated`, a local 12-hour clock with no
  AM/PM. The offset is learned per dataset from events that carry both `UtcTime` and `TimeCreated`.
- **Raw JSON fields are extracted once per row** (subquery), not once per condition. Inlining
  `json_extract_string` made rules with hundreds of values (e.g. malicious PowerShell cmdlets)
  exhaust 18.6 GB and fail silently: 99 true alerts were missing until this was fixed.
- **Bad upstream files don't stop the pipeline:** 6 OTRF pcaps are truncated (Zeek logs up to the
  cut are kept), a missing pcap only skips the pcap, and 404s aren't retried.
- **Network evidence (Zeek):** lateral movement is visible on the wire even when the source host
  raised no alert. PsExec shows up as `svcctl CreateServiceA → StartServiceA → DeleteService` from
  workstation5 to workstation6, and remote WMI as `IWbemLevel1Login NTLMLogin → IWbemServices ExecMethod`.
  The IP→host map is learned from host logs and is direction-aware: on an inbound WFP event the
  local IP is the *destination*.
- **Ground truth is human-labeled, without an LLM.** Using an LLM to write the answer key for an LLM
  benchmark would be circular. `tg label review` shows the evidence and a simple rules-based
  suggestion, and a person decides. Each label stores a fingerprint of the incident's events, so a
  label goes stale (instead of silently moving) if correlation changes.
- OTRF labels whole datasets with techniques, not single events, so per-incident ground truth is
  built by hand in week 3.
