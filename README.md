# Siddh Patel — Cybersecurity Portfolio

Two small projects built while preparing for SOC analyst internship/working-student
roles in Germany — one demonstrating practical tooling, one demonstrating real
detection-engineering content.

## [`event-id-triage/`](./event-id-triage)
**Windows Security Event ID Triage Helper** — takes a batch of Windows Security
Event IDs and produces a prioritized report explaining what each one means, why
it matters, and what to check first. A curated reference (16 key event types)
turned into an active triage tool rather than a static cheat sheet.

## [`sigma-detection-engine/`](./sigma-detection-engine)
**Sigma Detection Rules + Custom Validator** — three real Sigma-format detection
rules (LSASS credential dumping, suspicious PowerShell execution, scheduled-task
persistence) mapped to MITRE ATT&CK, plus a self-built Python engine that parses
and evaluates them against sample log data — including catching a deliberately
realistic false positive and explaining it, not hiding it.

## Background

Built on a foundation of hands-on web/network penetration testing (VAPT internship
at Cyber Security India) and an ongoing MSc in Computer and Systems Engineering at
TU Ilmenau, Germany. These projects reflect the shift from offensive testing toward
detection and security operations.

- [LinkedIn](https://www.linkedin.com/in/patel-siddh-3a87142a4/)
- [TryHackMe](https://tryhackme.com/p/SiddhPatel)
