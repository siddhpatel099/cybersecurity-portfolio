#!/usr/bin/env python3
"""
event_triage.py — Windows Security Event ID Triage Helper

Takes a batch of Windows Security Event IDs (as you'd get scanning a raw
log export or a SIEM query result) and produces a prioritized report:
what each one means, why it matters, and what specifically to check,
which MITRE ATT&CK technique each can indicate, and what benign activity
commonly causes it — sorted so the highest-priority events surface first.

Built for a genuinely common junior-SOC-analyst problem: staring at a
wall of unfamiliar Event IDs and not knowing which ones deserve your
attention first. This tool doesn't call an external API — it's a
curated, structured reference plus prioritization logic.

Author: Siddh Patel
"""

import argparse
import json
from collections import Counter
from pathlib import Path

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low (individually) / High (in context)": 1, "Low": 2}


def load_reference(path):
    with open(path) as f:
        return json.load(f)


def parse_ids(args, reference):
    if args.ids:
        raw = [i.strip() for i in args.ids.split(",") if i.strip()]
    else:
        with open(args.file) as f:
            raw = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    return raw


def triage(event_ids, reference):
    counts = Counter(event_ids)
    known, unknown = [], []
    for eid in counts:
        if eid in reference:
            entry = dict(reference[eid])
            entry["id"] = eid
            entry["count"] = counts[eid]
            known.append(entry)
        else:
            unknown.append(eid)
    known.sort(key=lambda e: SEVERITY_ORDER.get(e["severity_baseline"], 3))
    return known, unknown


def print_report(known, unknown):
    print(f"\n{'=' * 70}\nEVENT ID TRIAGE REPORT — {len(known)} recognized, {len(unknown)} unrecognized\n{'=' * 70}")

    for entry in known:
        sev = entry["severity_baseline"]
        if sev.startswith("High"):
            flag = "[HIGH]  "
        elif sev.startswith("Low (individually)"):
            flag = "[CTX]   "
        elif sev.startswith("Medium"):
            flag = "[MED]   "
        else:
            flag = "[low]   "
        print(f"\n{flag}Event {entry['id']} — {entry['name']}  (seen {entry['count']}x)")
        print(f"        Category: {entry['category']}")
        print(f"        Why it matters: {entry['why_it_matters']}")
        print(f"        Watch for: {entry['watch_for']}")
        attack = entry.get("attack", [])
        if attack:
            tags = "; ".join(f"{a['id']} {a['name']} [{a['tactic']}, {a['fit']}]" for a in attack)
            print(f"        ATT&CK (can indicate): {tags}")
        else:
            print("        ATT&CK (can indicate): no clean mapping")
        if entry.get("benign_causes"):
            print(f"        Often benign: {entry['benign_causes']}")

    if unknown:
        print(f"\n{'-' * 70}")
        print(f"Not in reference set (not necessarily unimportant — just not curated here yet): "
              f"{', '.join(sorted(set(unknown)))}")

    tactics = Counter(
        t.strip() for e in known for a in e.get("attack", []) for t in a["tactic"].split("/")
    )
    if tactics:
        print("\nATT&CK tactics touched by these events:")
        for tactic, n in tactics.most_common():
            print(f"  {tactic}: {n} mapping(s)")

    high_count = sum(1 for e in known if e["severity_baseline"].startswith("High"))
    print(f"\n{'=' * 70}")
    print(f"Summary: {high_count} high-priority event type(s) present — review those first.")


def main():
    parser = argparse.ArgumentParser(
        description="Triage a batch of Windows Security Event IDs by security relevance."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ids", help="Comma-separated Event IDs, e.g. 4624,4625,1102")
    group.add_argument("--file", help="Path to a text file with one Event ID per line")
    parser.add_argument("--reference", default=str(Path(__file__).resolve().parent / "event_reference.json"),
                         help="Path to the reference JSON file")
    args = parser.parse_args()

    reference = load_reference(args.reference)
    event_ids = parse_ids(args, reference)
    known, unknown = triage(event_ids, reference)
    print_report(known, unknown)


if __name__ == "__main__":
    main()
