# SOC Analyst Home Lab & Incident Investigations

Hands-on Tier 1 Security Operations Center (SOC) lab portfolio built on a virtualized **Ubuntu Linux** analysis environment in **Oracle VirtualBox**, documenting real-world phishing triage, static malware document analysis, and network packet capture (PCAP) investigations.

## Lab Environment & Tooling
* **Virtualization & OS:** Oracle VirtualBox, Ubuntu Linux (Analysis VM)
* **Phishing & Static Malware Triage:** `eioc.py`, `oledump.py`, `pdfid.py`, `sha256sum`, Sublime Text
* **Network Traffic Analysis:** Wireshark, `tshark`

## Completed Investigations

| # | Investigation | Key Techniques & Artifacts | Report |
| :--- | :--- | :--- | :--- |
| **01** | **Phishing & Malicious Attachment Triage** | Email header tracing, SPF/DKIM/DMARC verification, IOC defanging, SHA-256 hashing, static VBA macro (`oledump.py`) & malicious PDF (`pdfid.py`) analysis | [View Incident Report](01-phishing-investigation/incident-report.md) |
| **02** | **Network Traffic & PCAP Analysis** | Protocol hierarchy triage, DNS/HTTP extraction, cleartext malware payload discovery (`GET /86607.dat`), C2/exfiltration identification, and AD `drsuapi`/`samr`/`svcctl` inspection | [View PCAP Report](02-wireshark-pcap-analysis/pcap-analysis-report.md) |

## Planned Additions
* **03 — Snort IDS Rule Writing & Detection:** Custom `local.rules` signature authoring and live PCAP alert generation.
* **04 — SIEM Log Correlation:** Splunk / Wazuh ingestion and alert triage playbooks.
