# Windows Security Event ID Triage Helper

Takes a batch of Windows Security Event IDs and prints a prioritized report:
what each event means, why it matters, what to check first, which MITRE ATT&CK
technique it can indicate, and what benign activity commonly causes it.

Built for a common junior SOC problem: a wall of unfamiliar Event IDs and no
clear idea which ones deserve attention first.

## Run it

```bash
python3 event_triage.py --ids 4625,4625,4624,1102
python3 event_triage.py --file sample_event_ids.txt
```

No dependencies beyond the Python standard library.

## How the reference data works

`event_reference.json` holds 16 curated events. Each entry has:

| Field | Meaning |
|---|---|
| `name`, `category` | What the event is |
| `why_it_matters`, `watch_for` | Analyst guidance |
| `severity_baseline` | Default priority used for sorting |
| `attack` | ATT&CK technique(s) the event can indicate: id, name, tactic, and `fit` |
| `benign_causes` | Common harmless explanations, so alerts are not read as verdicts |

`fit` is either `direct` (the event records the technique's action itself, such
as clearing the audit log) or `contextual` (it only means something alongside
other evidence, such as a single failed logon). An Event ID is evidence, not a
verdict: the mapping says what an event *can* indicate. One event
(4726, account deleted) has no clean ATT&CK mapping and says so.

## Limits

- Mappings are one reviewer's judgement, checked against attack.mitre.org.
- 16 events is a starter set, not full coverage. Unknown IDs are listed, not ignored.
- Severity is a baseline. Real priority depends on the host, account and time.
