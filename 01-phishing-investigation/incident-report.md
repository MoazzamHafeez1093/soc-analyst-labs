# SOC Tier 1 Phishing & Malicious Attachment Investigation Report

## Case 1: Credential-Harvesting Phishing Email (`sample1.eml`)

### Headers
* **Date:** Fri, 16 Sep 2022 19:20:13 +0000
* **Subject:** `Re: Reminder: [Activity Report] Your account is sign in on a new device. Friday, September 16, 2022 #[636274168]`
* **To:** `asmith@hotmail.com`
* **From:** `cafepress@mail.cafepress.com` (Spoofed)
* **Return-Path:** `msprvs1=XjGVrJidPKaSN=bounces-098020-32419@tbh51blx.imdreampores.ovh`
* **Sender IP:** `209[.]85[.]221[.]104` (Brussels, BE — AS15169 Google LLC)
* **Message-ID:** `<Ti6MiLxTCWMiAH1sP7JxbGrEJIqKsD3Nv4CKIa8Mwrs@mail-pf1-f420.googlegroups.com>`
* **Authentication Results:** `SPF=none` (`smtp.mailfrom=tbh51blx.imdreampores.ovh`), `DKIM=none` (unsigned), `DMARC=fail` (`header.from=mail.cafepress.com`)

### Extracted URLs (Defanged)
* **Malicious Payload / Credential Harvester:** `hxxps[://]cabinetlekagni[.]com/`
* **Decoy / Template Assets:** Legitimate Uber email tracking and font links (`email[.]uber[.]com`, `d3smpkehiq8afm[.]cloudfront[.]net`, `s3[.]amazonaws[.]com/uber-static/...`) reused to mimic an authentic security alert.

### Artifact Analysis
* **Sender Analysis:** Clear sender spoofing and infrastructure mismatch. The visible `From` header claims `cafepress@mail.cafepress.com`, while the `Return-Path` points to an unrelated OVH subdomain (`tbh51blx.imdreampores.ovh`) and the `Message-ID` originates from `googlegroups.com` via Google relay IP `209[.]85[.]221[.]104`. Email authentication fails completely (`SPF=none`, `DKIM=none`, `DMARC=fail`), and the subject line uses artificial urgency ("account is sign in on a new device") with broken grammar.
* **URL Analysis:** The email body reuses an Uber HTML template to appear legitimate while embedding an unrelated external destination (`hxxps[://]cabinetlekagni[.]com/`) designed to redirect victims to a credential-harvesting page.

### Verdict
**Malicious — Confirmed Credential-Harvesting Phishing Email**

### Defense & Containment Actions
1. **Block IOCs:** Block `cabinetlekagni[.]com` and `tbh51blx.imdreampores.ovh` at the Secure Email Gateway (SEG), DNS filter, and web proxy.
2. **Mailbox Purge:** Search and soft-delete all messages matching the `Subject` or `Return-Path` domain across the organization's mailboxes.
3. **User Containment:** Verify via proxy/firewall logs whether `asmith@hotmail.com` (or any internal recipient) clicked `cabinetlekagni[.]com`; if clicked, force a password reset and revoke active sessions.
4. **Hardening:** Enforce strict DMARC rejection (`p=reject`) on inbound mail gateways for unauthenticated external domains.

---

## Case 2: Static Malicious Attachment & MalDoc/PDF Triage

### Extracted File Hashes (SHA-256)
| File Name | SHA-256 Hash | Triage Notes |
| :--- | :--- | :--- |
| `sample1.xlsm` | `7637a06005c3e90cedae65054c0458d02a66865e1f91c61b5b7ba1ccf3303587` | Macro-enabled Excel workbook; active VBA macro stream detected |
| `pdf-doc-vba-eicar-dropper.pdf` | `86a96ec03ba8242c1486456d67ee17f919128754846dbb3bdf5e836059091dba` | Malicious PDF with auto-execution JavaScript & embedded payload |
| `opszx.scr.exe` | `481fe3840d515d4d19d6fb16143aa6845b9df798fe8d6c843297d34219cb14d0` | Double-extension executable masquerading as a screensaver |
| `BankPaymAdviceVend.Report.docx` | `2e1408013503cbc13466e2041bd3e045833ce65f5c91b7226e28e27d43d6eaf9` | Payment-lure Word document |
| `may-document_71837433.pdf` | `0b9b240c69ba1cd5c06b160021798f3b0ddfd855aad6fd6aeda421a79341b7f4` | Generic lure PDF attachment |

### Static Analysis Findings
* **MalDoc Analysis (`oledump.py` on `sample1.xlsm`):** Identified an embedded `xl/vbaProject.bin` container with an active VBA macro stream at **`A4: M 634 'VBA/ThisWorkbook'`** (uppercase `M` indicates executable macro code) alongside `A3: m 169 'VBA/Sheet1'`.
* **PDF Analysis (`pdfid.py` on `pdf-doc-vba-eicar-dropper.pdf`):** Flagged four high-risk dropper indicators inside a 9-object `%PDF-1.1` file: `/JS (1)`, `/JavaScript (1)`, `/OpenAction (1)`, and `/EmbeddedFile (1)`—indicating the PDF automatically triggers embedded JavaScript upon opening to drop or execute an embedded file.

### Evidence Screenshots
#### 1. Email Headers & Extracted IOCs (`eioc.py`)
![Email Headers and IOCs](screenshots/01-email-headers-ioc.png)

#### 2. Suspicious Attachment SHA-256 Hashes
![Attachment Hashes](screenshots/02-attachment-hashes.png)

#### 3. Static MalDoc (`oledump.py`) & PDF (`pdfid.py`) Analysis
![Static MalDoc and PDF Analysis](screenshots/03-static-maldoc-pdf.png)
