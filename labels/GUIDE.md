# Labeling guide

Labels are the answer key for the benchmark, so every incident gets judged by the same rules.
Run `uv run tg label review` in a terminal. Answers are saved after each incident.

## What you are labeling

An **incident** is every low-or-higher Sigma alert on one host within a 30-minute window. You label
**what the events in this incident show**. The OTRF dataset title is a hint, not the answer.

## 1. Verdict

| Verdict | Use when |
|---|---|
| `malicious` | At least one event in the incident is attacker activity: the technique under test, a C2 stager, recon run by the implant, credential access, and so on. |
| `benign` | Every alerted event is normal system or admin activity. Typical examples: Azure guest agent, Windows Update, the DC's own PowerShell / WMI housekeeping, the logging pipeline (WEC). |
| `unsure` | You can't tell from the evidence shown. Say why in notes. Unsure incidents are left out of accuracy scores and counted separately. |

An incident that mixes attack and noise is `malicious`: an analyst must not close it.

## 2. Techniques

List the ATT&CK technique IDs that **these events** prove, using the most specific sub-technique you
can defend. Don't copy a Sigma rule's tags without checking them (a rule may say "CobaltStrike"
for an Empire service install). Don't add the dataset's technique if its events aren't in this
incident (for example, the source host only ran the stager).

Common ones in OTRF:

| You see | Technique |
|---|---|
| `powershell -noP -sta -w 1 -enc ...` (Empire launcher) | T1059.001 PowerShell |
| AMSI bypass in a script block (`AmsiUtils`, `cachedGroupPolicySettings`) | T1562.001 Impair Defenses |
| Service created remotely via svcctl, then runs PowerShell | T1569.002 Service Execution, T1543.003 Windows Service |
| Remote service creation over SMB/RPC from another host | T1021.002 SMB/Windows Admin Shares |
| `wmiprvse.exe` spawning PowerShell, IWbemServices ExecMethod on the wire | T1047 WMI |
| LSASS access / dump (comsvcs MiniDump, procdump, Mimikatz) | T1003.001 LSASS Memory |
| `schtasks /create` | T1053.005 Scheduled Task |
| Registry Run keys | T1547.001 Registry Run Keys |
| `whoami`, `net user`, `net group` | T1033 / T1087 Discovery |

## 3. Key events

Pick the 1–4 `event_uid`s that **prove** the verdict: the smallest set you would paste into a
ticket. For benign incidents, pick the events that show why it's benign. Later the LLM is checked
against these: did it cite real evidence?

## 4. Severity

| Severity | Meaning |
|---|---|
| critical | Credential theft or domain compromise in progress (LSASS dump, DCSync, NTDS.dit) |
| high | Confirmed execution, persistence or lateral movement by an attacker |
| medium | Suspicious, likely malicious, but limited impact shown (discovery only, failed attempt) |
| low | Probably benign, or noise worth a glance |
| informational | Benign, no action |

## 5. Notes

Write one sentence on *why*, e.g. "Empire launcher via remote service 'Updater' from ws5; AMSI
bypass; whoami". Notes are how a reviewer can check your call.

## Rules for yourself

- Decide from the evidence shown (`tg label show <id> --events 30` shows more). If you have to
  guess, use `unsure`.
- The suggestion is rules-based and often wrong about techniques. Don't just press Enter.
- Prefer human labels. The current 124 were drafted by Claude at the project owner's request and are
  marked `labeled_by: claude`; when you check one and agree or fix it, relabel it with `tg label set`
  so it is recorded as `human`. Never use the models under test to decide labels.
