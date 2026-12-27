# Network Traffic & PCAP Investigation Report (`2023-02-03.pcap`)

## Executive Summary
Analyzed a 31.1 MB packet capture (55,207 frames) using **Wireshark** and **`tshark`** to investigate suspicious activity originating from internal Windows workstation **`10.0.0.149`** (`DESKTOP-E7FHJS4`, domain `work4us.org`). Investigation confirmed a cleartext malware payload download over HTTP, sustained external C2 communication, high-volume outbound data transfer, and post-exploitation Active Directory activity targeting Domain Controller **`10.0.0.6`**.

---

## Key Findings & Attack Timeline

| Phase | Indicator / Evidence | Details |
| :--- | :--- | :--- |
| **Compromised Host** | `10.0.0.149` (`DESKTOP-E7FHJS4`) | Internal workstation on `work4us.org` domain |
| **Payload Delivery** | `hxxp[://]128[.]254[.]207[.]55/86607.dat` | Cleartext HTTP `GET` request downloading **1,830 kB** in **2.21 seconds** (`1,924` frames) |
| **Suspicious DNS** | `ferlintiozzo[.]com`, `fgbjdgdwm[.]work4us[.]org` | External domain lookup alongside internal AD enumeration (`_ldap._tcp.dc._msdcs.work4us.org`) |
| **Post-Exploitation / AD Abuse** | `10.0.0.149 <-> 10.0.0.6` (`12,040` frames, `7,649 kB`) | Heavy `DCERPC` (`drsuapi`: 842 frames, `samr`: 30 frames, `svcctl`: 28 frames), `LDAP` (1,278 frames), `SMB2` (744 frames), and `Kerberos` (46 frames)—consistent with AD reconnaissance, remote service execution, and potential DCSync credential dumping |
| **Suspected C2 Beaconing** | `10.0.0.149 <-> 78[.]31[.]67[.]7` | Persistent bidirectional session spanning **8,972 seconds (~2.5 hrs)** across `3,913` frames |
| **Suspected Exfiltration** | `10.0.0.149 -> 5[.]75[.]205[.]43` | High-volume outbound burst of **2,744 kB** sent in **21.8 seconds** (`4,127` frames) |

---

## Wireshark & `tshark` Filters Used
* **Protocol Triage:** `tshark -r - -q -z io,phs < 2023-02-03.pcap`
* **DNS Query Extraction:** `dns.flags.response == 0`
* **Payload Delivery Isolation:** `http.request && ip.addr == 128.254.207.55`
* **AD / Lateral Movement Inspection:** `drsuapi || samr || svcctl`
* **Top Talkers & Exfiltration Triage:** `tshark -r - -q -z conv,ip < 2023-02-03.pcap`

---

## Indicators of Compromise (Defanged)
* **Malware Payload URL:** `hxxp[://]128[.]254[.]207[.]55/86607.dat`
* **Suspicious External IPs:** `128[.]254[.]207[.]55`, `5[.]75[.]205[.]43`, `78[.]31[.]67[.]7`, `102[.]156[.]32[.]143`
* **Suspicious Domain:** `ferlintiozzo[.]com`
* **Affected Internal Hosts:** `10.0.0.149` (Source), `10.0.0.6` (Target DC)

---

## Containment & Remediation Recommendations
1. **Network Isolation:** Immediately isolate `10.0.0.149` (`DESKTOP-E7FHJS4`) from the corporate network via EDR/switch quarantine.
2. **Perimeter Blocking:** Block `128[.]254[.]207[.]55`, `5[.]75[.]205[.]43`, `78[.]31[.]67[.]7`, and `ferlintiozzo[.]com` at the firewall and DNS sinkhole.
3. **Active Directory Recovery:** Because `drsuapi` (842 frames) indicates potential DCSync credential theft against `10.0.0.6`, audit Domain Controller security logs (Event IDs `4662`, `4624`, `7045`), reset compromised accounts, and perform a double `krbtgt` password reset if unauthorized replication is confirmed.
4. **Artifact Recovery:** Extract `86607.dat` via Wireshark (**File → Export Objects → HTTP**) inside an isolated sandbox for hash reputation lookup and malware family identification.

---

## Evidence Screenshots
#### 1. Cleartext HTTP Payload Download (`GET /86607.dat`)
![HTTP Payload Download](screenshots/01-http-payload-download.jpg)

#### 2. Post-Exploitation AD Enumeration & `drsuapi` / `svcctl` Traffic
![AD Recon and DRSUAPI Traffic](screenshots/02-ad-recon-drsuapi.jpg)
