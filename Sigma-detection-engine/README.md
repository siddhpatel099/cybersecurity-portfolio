# Sigma Detection Engineering — Rules + Custom Validator

Four Sigma-format detection rules for classic MITRE ATT&CK techniques, plus a
self-built Python engine to validate them against sample log data — proving each
rule fires on malicious activity and examining its false-positive behavior on
realistic benign activity.

## Why this project, and why self-built

Sigma (https://github.com/SigmaHQ/sigma) is the industry-standard, SIEM-agnostic
format for writing detection logic — the same rules convert into Splunk SPL,
Elastic queries, or Microsoft Sentinel KQL. Real SOC job postings consistently
ask for exactly this: understanding of attacker TTPs mapped to MITRE ATT&CK,
SIEM detection content, and — critically — the ability to reason about
**false-positive rate and coverage gaps**, not just write a rule that "works."

Rather than using the official `pySigma` conversion library, I built my own
evaluator engine from the Sigma spec by hand: it parses the YAML rule structure,
implements field matching with Sigma's `contains` / `startswith` / `endswith`
modifiers, and evaluates `and` / `or` / `not` logic in the `condition` field.
This demonstrates understanding of *how Sigma actually works*, not just how to
call a library that does it for you.

## What's included

- **`rules/`** — 4 Sigma detection rules (real YAML format, each mapped to a MITRE ATT&CK technique):
  - `lsass_dump.yml` — Credential Access via LSASS memory dumping, from the process command line ([T1003.001](https://attack.mitre.org/techniques/T1003/001/))
  - `lsass_process_access.yml` — the same technique, detected from Sysmon Event ID 10 (a process opening a handle to `lsass.exe`), so it does not depend on the command line
  - `suspicious_powershell.yml` — Execution via flagged PowerShell usage ([T1059.001](https://attack.mitre.org/techniques/T1059/001/))
  - `scheduled_task_persistence.yml` — Persistence via scheduled task creation ([T1053.005](https://attack.mitre.org/techniques/T1053/005/))
- **`sample_logs/process_creation_events.json`** — 12 synthetic Windows events (process creation and Sysmon process access): a mix of malicious activity matching each technique and realistic benign "noise" (including one deliberately chosen to trigger a false positive)
- **`sigma_validator.py`** — the evaluation engine

## Running it

```bash
pip install pyyaml
python3 sigma_validator.py
```

## Results

```
=== LSASS Memory Dump via Known Tools or APIs ===
  FIRED [EXPECTED] — LSASS dump via comsvcs.dll
  FIRED [EXPECTED] — procdump against lsass
  FIRED [EXPECTED] — comsvcs.dll dump by process ID, no 'lsass' in the command line

=== Suspicious Process Access to LSASS ===
  FIRED [EXPECTED] — untrusted binary opens lsass.exe with full access (Sysmon Event 10)

=== Scheduled Task Creation for Persistence ===
  FIRED [EXPECTED] — malicious persistence task
  FIRED [!! CHECK] — legitimate Adobe updater task (documented false positive)

=== Suspicious PowerShell Execution Flags ===
  FIRED [EXPECTED] — encoded download cradle

4 rules evaluated against 12 sample log events — 7 total detections
```

The scheduled-task rule's false positive on the Adobe updater is expected and
documented in the rule's own `falsepositives` field — legitimate software
installers routinely create scheduled tasks. In a real SOC, this is exactly the
kind of finding that drives rule tuning (e.g., excluding known-good installer
paths) rather than raising the detection threshold and losing true positives.

## What each rule looks for

| Rule | Technique | Detects |
|---|---|---|
| LSASS Memory Dump | T1003.001 | A comsvcs.dll MiniDump call (which takes a process ID, so the command line need not say "lsass"), or a command line naming lsass together with procdump or rundll32 |
| LSASS Process Access | T1003.001 | Sysmon Event 10 where a process outside a known-good folder opens `lsass.exe` with memory-read access rights |
| Suspicious PowerShell | T1059.001 | PowerShell invocations with encoding, hidden-window, bypass, or download-cradle flags |
| Scheduled Task Persistence | T1053.005 | schtasks.exe calls with `/create` |

## Known limits

- The samples and the rules were written together, so a pass shows the logic works as intended, not that it catches real attacks.
- The first LSASS rule originally depended on the string `lsass` appearing in the command line, which a real comsvcs.dll dump does not contain; the rule was rewritten and a process-ID sample added to cover it. The command-line rules remain easy to evade by renaming binaries or using abbreviated flags (for example `-ec` for PowerShell), so they are a first layer, not full coverage.
- The known-good filter in `lsass_process_access.yml` is a minimal example; a real deployment needs an allow-list built from the environment's own baseline.

## Possible extensions

- Add more techniques (e.g., T1218 LOLBins, T1055 Process Injection)
- Swap in the real `pySigma` + backend converter to generate actual Splunk SPL / KQL from these same rules
- Feed real Sysmon logs from a home lab instead of synthetic samples
- Track precision/recall metrics as the rule set grows

## Disclaimer

Built for educational and portfolio purposes using synthetic log data only.
