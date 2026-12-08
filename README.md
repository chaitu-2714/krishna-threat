# AI-Based Insider Threat Detection System

> University CS Project — Real-Time User Behaviour Analytics (UBA) Engine

---

## Architecture

```
┌─────────────────────┐        TCP/8080         ┌──────────────────────────┐
│   Python Agent      │  ─── JSON stream ──►  │   Java Backend           │
│   (Windows)         │                         │                          │
│  • Active window    │                         │  SocketServer            │
│  • Browser URL      │                         │    │                     │
│  • Network I/O      │                         │    ▼                     │
└─────────────────────┘                         │  ThreatDetectionEngine   │
                                                │    │            │        │
                                                │    ▼            ▼        │
                                                │  activity   threat       │
                                                │  _logs      _alerts      │
                                                │    │            │        │
                                                │    └────┬───────┘        │
                                                │         ▼                │
                                                │      MySQL DB            │
                                                │         +                │
                                                │      DashboardUI         │
                                                └──────────────────────────┘
```

---

## Project Structure

```
insider-threat-detection/
├── database/
│   ├── schema.sql                 # MySQL table definitions
│   ├── migration_v2_severity.sql  # v1 → v2 (severity scoring)
│   ├── migration_v3_features.sql  # v2 → v3 (canary, drip, user risk)
│   ├── migration_v4_usb_phishing.sql  # v3 → v4 (USB events, phishing)
│   ├── migration_v5_auth.sql          # v4 → v5 (accounts, notifications)
│   └── migration_v6_response.sql      # v5 → v6 (response actions)
├── python_agent/
│   ├── agent.py                   # Endpoint data collector
│   └── requirements.txt
└── java_backend/
    ├── src/
    │   ├── ActivityData.java      # JSON ↔ POJO mapping
    │   ├── DatabaseManager.java   # JDBC (MySQL) layer
    │   ├── SocketServer.java      # TCP listener (port 8080)
    │   ├── ThreatDetectionEngine.java  # UBA rules + scoring engine
    │   ├── Severity.java          # 5 severity bands + response SLA
    │   ├── RiskSignal.java        # One contributing factor
    │   ├── RiskAssessment.java    # Score, band, breakdown
    │   ├── DashboardUI.java       # Swing GUI
    │   ├── PhishingDetector.java  # Offline phishing heuristics
    │   ├── SelfTest.java          # Offline demo of the scoring model
    │   ├── DashboardSnapshot.java # Headless PNG renderer for screenshots
    │   ├── AuthManager.java       # Login, accounts, grants (PBKDF2)
    │   ├── AppUser.java           # Account + role + grants
    │   ├── AccessResource.java    # What can be granted
    │   ├── PolicyEngine.java      # Detection → misuse of access
    │   ├── AdminNotifier.java     # Notification to the administrator
    │   ├── IncidentNarrator.java  # LLM / offline explanation
    │   ├── LoginDialog.java       # Sign-in window
    │   ├── UserAdminDialog.java   # Create users, set grants
    │   ├── NotificationsDialog.java # Administrator inbox
    │   ├── AuthSelfTest.java      # Offline access-control demo
    │   ├── HuntIndex.java         # Searchable telemetry index
    │   ├── HuntDialog.java        # Threat-hunting search bar
    │   ├── ResponsePlaybook.java  # Proposed containment actions
    │   ├── ResponseDialog.java    # Admin approval queue
    │   ├── SimplePdf.java         # Dependency-free PDF writer
    │   ├── CaseReportExporter.java# Incident dossier (PDF + CSV)
    │   ├── FeaturesSelfTest.java  # Offline demo of all three
    │   └── ProtocolSelfTest.java  # TCP listener + parser demo
    │   └── Main.java              # Entry point / wiring
    ├── lib/                       # Place JARs here (see Setup)
    ├── llm.properties             # LLM endpoint for explanations (off by default)
    ├── compile.bat                # One-click compile & run
    ├── selftest.bat               # Compile + run the severity self-test
    ├── screenshots.bat            # Render dashboard PNGs for the report
    ├── authtest.bat               # Offline access-control self-test
    ├── featurestest.bat           # Offline hunting / response / case-report test
    └── protocoltest.bat           # Socket protocol self-test (module 2)
```

---

## Setup & Run

### Step 1 — Database

```sql
-- In MySQL Workbench or CLI:
source database/schema.sql
```

Already have a database from an earlier version? Apply the severity migration
once instead of re-creating it:

```sql
source database/migration_v2_severity.sql
```

Upgrading from the severity version to this one:

```sql
source database/migration_v3_features.sql
```

Upgrading to USB + phishing support:

```sql
source database/migration_v4_usb_phishing.sql
```

Then open `java_backend/src/DatabaseManager.java` and set:
```java
private static final String DB_PASSWORD = "your_mysql_password";
```

### Step 2 — Java Dependencies (drop JARs in `java_backend/lib/`)

| Library | Version | Download |
|---|---|---|
| MySQL Connector/J | 8.x | https://dev.mysql.com/downloads/connector/j/ |
| Gson | 2.10.x | https://repo1.maven.org/maven2/com/google/code/gson/gson/2.10.1/gson-2.10.1.jar |

### Step 3 — Compile & Launch Java Backend

```batch
cd java_backend
compile.bat
```

### Step 4 — Install Python Agent Dependencies

```bash
cd python_agent
pip install -r requirements.txt
```

### Step 5 — Run Python Agent

```bash
python agent.py
```

The agent runs two loops:

* **Activity** — foreground window, browser URL, per-process network counters,
  every 3 seconds.
* **USB watcher** — a background thread that scans removable drives every
  5 seconds, reports drives appearing / disappearing, and diffs the file tree so
  every newly created or modified file on the pendrive is reported with its name,
  full path and size.

Each frame carries `event_type` (`activity`, `usb_insert`, `usb_remove`,
`usb_copy`) plus `user` and `host`.

---

## Severity Scoring Model (v2)

Every detection is scored **0–100** and mapped to a severity band. Both the
score and the band are stored in MySQL and shown on the dashboard, and each
alert keeps the per-signal breakdown that produced it.

### Bands

| Band | Score | Required response |
|---|---|---|
| LOW | 1 – 29 | Log and review in the weekly report |
| MEDIUM | 30 – 54 | Analyst review within 24 hours |
| HIGH | 55 – 79 | Investigate within 4 hours |
| CRITICAL | 80 – 100 | Escalate immediately — SOC priority 1 |

### Base signals

| Signal | Points | MITRE ATT&CK | Trigger |
|---|---|---|---|
| `URL_PIRACY` | +65 | T1204 User Execution | `movierulz`, `torrentz`, `piratebay`, `1337x`, `rarbg`, `putlocker`, `tamilrockers` |
| `URL_ANONYMISER` | +85 | T1567.002 Exfil to Cloud Storage | `mega.nz`, `anonfiles`, `zippyshare`, `uploadhaven`, `filecrypt` |
| `URL_LEAK_CHANNEL` | +90 | T1567 Exfil Over Web Service | `darkweb`, `pastebin.com/raw` |
| `EXFIL_SPIKE` | +60 … +100 | T1048 Exfil Over Alt. Protocol | `bytes_sent` Z-score > 3.5σ and > 500 KB; +6 points per extra σ, saturating at 15σ |
| `SLOW_DRIP` | +70 | T1030 Data Transfer Size Limits | Sustained 10-minute upload rate ≥ 3× the long-term (≈100 min EMA) rate, with no single frame above the 500 KB spike threshold |
| `CANARY_HIT` | +88 | T1005 Data from Local System | A honeytoken file name appears in the active window (`salary_master`, `client_master.csv`, `aadhaar_dump`, `credential_vault`, `honeytoken`, `canary`, `do_not_open`) |
| `USB_COPY` | +25 | T1052.001 Exfiltration Over USB | Any file written to a removable drive. Logged and displayed even when it is not an alert |
| `USB_SENSITIVE_FILE` | +45 | T1052.001 | Copied file has a data extension (`.sql .bak .csv .xlsx .pdf .docx .pst .zip …`) or a data keyword (`salary`, `kyc`, `customer`, `aadhaar`, `bank` …) |
| `USB_LARGE_COPY` | +15 | T1052.001 | A single copied file is 50 MB or larger |
| `USB_BULK_COPY` | +15 | T1052.001 | 10 or more files copied to removable media within 5 minutes |
| `PHISH_BRAND_IMPERSONATION` | +80 | T1566.002 | Brand name in the host but the domain is not owned by that brand (`icicibank.com.secure-login.top`) |
| `PHISH_PUNYCODE` | +75 | T1566.002 | `xn--` in the host (homograph attack) |
| `PHISH_IP_LITERAL` | +70 | T1566.002 | Login-style URL served straight from an IP address |
| `PHISH_AT_TRICK` | +60 | T1566.002 | `http://bank.com@evil.tk/` — everything before `@` is ignored by the browser |
| `PHISH_SUSPICIOUS_TLD` | +45 | T1566.002 | High-abuse TLD: `.zip .mov .tk .xyz .top .click …` |
| `PHISH_URL_SHORTENER` | +40 | T1566.002 | `bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, `cutt.ly` … |
| `PHISH_CREDENTIAL_PATH` | +35 | T1566.002 | `/login /verify /kyc /secure` on a domain that is not a known brand |
| `PHISH_DEEP_SUBDOMAINS` | +30 | T1566.002 | 4+ subdomain levels used to look official |
| `PHISH_URGENT_LURE` | +25 | T1566 Phishing | "urgent", "account suspended", "KYC update", "claim now" in a mail client's window title |

### Context modifiers (applied only when a base signal fired)

| Signal | Points | Trigger |
|---|---|---|
| `OFF_HOURS` | +8 | Frame outside 09:00–19:00, or on Saturday / Sunday |
| `SENSITIVE_WINDOW` | +7 | Window title matches payroll / Aadhaar / KYC / confidential / credentials / NDA … |
| `RECIDIVISM` | +5 each (max +15) | Each earlier alert in the last 60 minutes |
| `HIGH_VOLUME` | +10 | ≥ 25 MB uploaded in the last 10 minutes |

Total is capped at 100. The standard deviation has a 10% noise floor so a flat
baseline cannot produce an infinite Z-score.

### What makes this build different

1. **Explainable severity** — every alert stores the signals and points that
   produced it (`signals` column, popup breakdown), not just a number.
2. **MITRE ATT&CK mapping** — the dominant signal's technique is stored on the
   alert and shown in the popup, so alerts speak the language of a SOC.
3. **Honeytoken (canary) detection** — decoy file names nobody has a business
   reason to open. A hit is close to a certain indicator of intent, so it scores
   +88 on its own.
4. **Slow-and-low exfiltration (T1030)** — the rolling 20-sample baseline adapts
   to a steady drip within minutes, which is exactly how a Z-score rule is
   evaded. A slow long-term EMA (≈100 min) does not adapt, and the gap between
   the recent 10-minute rate and that EMA is the signal.
5. **Per-user risk score with time decay** — each `user@host` carries a 0–100
   score that rises on every alert and halves every 2 hours of quiet. The
   dashboard "User Risk" board shows the riskiest users live, and the score is
   upserted into `user_risk`.
6. **Correlated scoring** — weak signals add up, so a first-time offender and a
   repeat offender get different severities for the same rule hit.
7. **Testable by design** — the engine takes an injectable clock, so the
   slow-and-low rule is verified in the self-test with a virtual 35-minute
   timeline instead of a 35-minute wait.
8. **Removable-media monitoring** — the agent watches every pendrive: insertion,
   removal, and each file written to it (name, full path, size). Every event is
   shown on the dashboard USB panel; data-bearing, large or bulk copies raise a
   graded alert (T1052.001).
9. **Offline phishing detection** — brand impersonation, punycode homographs, IP
   literals, the `@` trick, abusive TLDs, shorteners, credential-harvest paths and
   urgency lures in mail windows. No feed, no API key, works air-gapped.

## Threat hunting, case reports and automatic response

### Hunt — ask the telemetry a question

Admin → **Hunt**. A small query language over the indexed events (live session
plus the recent rows loaded from MySQL):

| Field | Example |
|---|---|
| `user`, `host` | `user=priya` |
| `type` | `type=usb_copy` · `type=alert` · `type=activity` |
| `signal` | `signal=POLICY` · `signal=USB_SENSITIVE` |
| `url`, `file`, `window` | `url contains mega.nz` · `file contains kyc` |
| `band`, `score` | `band=CRITICAL` · `score>70` |
| `after`, `before` | `after=2026-11-01` |

Join terms with `AND`:

```
user=priya AND signal=USB AND score>70
```

Results export to CSV.

### Case report — one incident, one document

Admin → **Case report** writes `reports/case_<user>_<timestamp>.pdf` plus a
`.csv` of the same data. The PDF is generated by `SimplePdf` — a small
hand-written PDF writer, so no extra library is added to the project. Sections:
subject and grants, incident (score, band, technique), the full signal
breakdown, an evidence timeline, the administrator explanation, recommended
containment and a chain-of-custody note.

### Response playbooks — propose, approve, enforce

When the policy engine confirms a misuse, the playbook proposes containment and
the administrator decides in **Actions**:

| Rule | Proposed action |
|---|---|
| CRITICAL violation | Revoke the grant that **enabled** the action (a pendrive copy takes `USB_EXPORT` away) |
| 3+ violations in 24 h | Disable the account |
| Risk score 90+ | Force re-authentication |

Nothing is enforced until an administrator approves it, and every proposal and
decision is stored in `response_actions` — the audit trail of the response, not
just of the detection.

### Step-up authentication

If the signed-in account's risk is CRITICAL (or a `FORCE_REAUTH` action was
approved), the dashboard asks for the password again before opening user
management, approving an action, or exporting a case report.

### Offline spool (agent)

If the backend is unreachable, `agent.py` writes the undelivered frames to
`spool.dat`, encrypted with Fernet when `cryptography` is installed, and replays
them in order on reconnect — an insider cannot hide events by cutting the link.

```batch
cd java_backend
featurestest.bat     :: hunting, playbook approval and case report, offline
```

## Authentication, roles and access control

Two roles, decided by the account — not by a dropdown at login.

| Role | Can do |
|---|---|
| `ADMIN` | Everything: dashboard, user management, access grants, notifications, explanations |
| `USER`  | Signs in and works; every detection is checked against the grants the administrator gave them |

**First-run accounts** (change the passwords after the first login):

| Username | Password | Role | Grants |
|---|---|---|---|
| `admin` | `Admin@123` | ADMIN | all |
| `priya` | `Priya@123` | USER | `USB_EXPORT`, `AFTER_HOURS` |
| `arjun` | `Arjun@123` | USER | `CLOUD_STORAGE` |

Passwords are stored as PBKDF2-HMAC-SHA256 (20,000 iterations, per-user salt),
never in clear text.

### Grants

An administrator grants any of these in the **Users** dialog:

| Grant | Covers |
|---|---|
| `USB_EXPORT` | Copying files to removable media |
| `SENSITIVE_FILES` | Payroll / Aadhaar / KYC / customer files |
| `CLOUD_STORAGE` | MEGA, anonymous file-shares, leak channels |
| `BLACKLIST_SITES` | Piracy and other blacklisted sites |
| `AFTER_HOURS` | Working outside 09:00–19:00 or at weekends |
| `HONEYTOKENS` | Touching a canary file |
| `EXTERNAL_UPLOAD` | Large or sustained external uploads |

### Misuse → notification

Every detection signal is mapped to the grant it needs. If the account does not
hold it, the engine adds a `POLICY_*` signal (+60) and the administrator gets a
notification with an explanation:

```
priya (USB_EXPORT, AFTER_HOURS) copies customer_master.xlsx to E:
  USB_COPY                    +25
  USB_SENSITIVE_FILE          +45
  POLICY_SENSITIVE_NOT_GRANTED +60   ← no grant for "Sensitive / classified files"
  TOTAL 100 / 100 → CRITICAL  (T1052.001)
  → administrator notification: "Access misuse by priya — 1 permission(s) broken"
```

Administrators are exempt (they are the watchers), and an unregistered endpoint
account raises one `POLICY_UNREGISTERED_ACCOUNT` notice per hour.

### The explanation (LLM)

`IncidentNarrator` writes the notification body. With a model configured it asks
any OpenAI-compatible endpoint; otherwise it composes the same structure offline:

```
WHAT HAPPENED / WHY IT IS A MISUSE OF ACCESS / EVIDENCE / WHAT TO CHECK NEXT
```

Enable a model in `java_backend/llm.properties` (a local Ollama server needs no
key):

```properties
llm.enabled=true
llm.base_url=http://localhost:11434/v1
llm.api_key=ollama
llm.model=llama3.1
```

With `llm.enabled=false` (the default) nothing leaves the machine — the offline
template is used. Every notification records which mode produced it
(`admin_notifications.mode`).

### Try the access control without a database

```batch
cd java_backend
authtest.bat
```

Runs `AuthSelfTest`: login for both roles, an admin creating a user and granting
access, a user breaking their grants, and the notification the admin receives.

### Screenshots for the report

The dashboard can render itself to PNG without a display or a database:

```batch
cd java_backend
screenshots.bat
```

It writes `01_dashboard.png`, `02_usb_panel.png`, `03_alert_detail.png` and
`04_risk_and_alerts.png` into `java_backend/screenshots/`. The images come from
the real `DashboardUI` (built with `createWindow = false`), fed with the same
objects the backend sends, so they match what you see on screen.

### Port override

Port 8080 is the default. If it is already taken, start the backend on another
port and point the agent at it:

```bash
java -Dinsiderthreat.port=18080 -cp "out;lib/*" com.insiderthreat.Main
ITDS_PORT=18080 python agent.py
```

### Try it without a database

```batch
cd java_backend
selftest.bat
```

Runs `com.insiderthreat.SelfTest` against synthetic frames and prints the
score, band and breakdown for each scenario — no MySQL, no GUI, no agent.

### Existing databases

A database created from the original schema needs one migration:

```sql
source database/migration_v2_severity.sql
```

Upgrading from the severity version to this one:

```sql
source database/migration_v3_features.sql
```

It adds the `severity` and `signals` columns and back-fills the band for old
rows.

---

## Threat Alert Flow

```
Detection → RiskAssessment (signals → score → band → technique)
                    │
                    ├── INSERT into threat_alerts (score, band, technique, user, breakdown)
                    ├── UPSERT user_risk (per-user decayed score)
                    │
                    ├── USB frames → INSERT into usb_events (always)
                    │                + dashboard USB panel row
                    └── Dashboard.showThreatAlert(assessment)
                              │
                         System BEEP
                              │
                    JOptionPane popup: score / 100, band,
                    required response, per-signal breakdown
                              │
                    Alert History row (colour-coded by band)
                              │
                    Status bar counters: CRITICAL / HIGH / MEDIUM
```
