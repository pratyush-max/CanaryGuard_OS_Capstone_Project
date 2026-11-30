<div align="center">

<img src="docs/assets/canaryguard-banner.svg" alt="CanaryGuard — Detect. Contain. Recover." width="100%" />

<br />

# CanaryGuard

**Real-Time Linux File-System Threat Detection, Decoy Tripwires, and Tracked Process Containment**

***Detect. Contain. Recover.***

<p>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Flask-3.1-000000?style=flat-square&logo=flask&logoColor=white" alt="Flask 3.1" />
  <img src="https://img.shields.io/badge/Linux-inotify%20%7C%20%2Fproc%20%7C%20POSIX-FCC624?style=flat-square&logo=linux&logoColor=black" alt="Linux inotify, /proc, and POSIX signals" />
  <img src="https://img.shields.io/badge/Next.js-15-000000?style=flat-square&logo=next.js&logoColor=white" alt="Next.js 15" />
  <img src="https://img.shields.io/badge/TypeScript-5.7-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript 5.7" />
  <img src="https://img.shields.io/badge/Watchdog-7.1-00B4AB?style=flat-square" alt="Python Watchdog 7.1" />
  <img src="https://img.shields.io/badge/SQLite-3-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite 3" />
  <a href="https://github.com/pratyush-max/CanaryGuard_OS_Capstone_Project/actions/workflows/ci.yml">
    <img src="https://img.shields.io/badge/GitHub%20Actions-CI%20Configured-00FF9D?style=flat-square&logo=githubactions&logoColor=black" alt="GitHub Actions CI Workflow" />
  </a>
</p>

<p>
  <a href="#2-project-overview">Overview</a> •
  <a href="#3-feature-highlights">Features</a> •
  <a href="#4-dashboard-preview">Screenshots</a> •
  <a href="#5-system-architecture">Architecture</a> •
  <a href="#9-installation">Installation</a> •
  <a href="#11-how-to-demonstrate">Live Demo</a> •
  <a href="#12-sample-inputs-and-outputs">Traces</a> •
  <a href="#13-testing">Testing</a> •
  <a href="#16-limitations-and-safety">Safety</a>
</p>

<p>
  <strong>Repository:</strong>
  <a href="https://github.com/pratyush-max/CanaryGuard_OS_Capstone_Project">github.com/pratyush-max/CanaryGuard_OS_Capstone_Project</a>
  &nbsp;|&nbsp;
  <a href="docs/report/TECHNICAL_REPORT.md">Technical Report</a>
  &nbsp;|&nbsp;
  <a href="docs/ARCHITECTURE.md">Architecture Guide</a>
  &nbsp;|&nbsp;
  <a href="docs/DEMO_GUIDE.md">Presentation &amp; Viva Guide</a>
  &nbsp;|&nbsp;
  <a href="SECURITY.md">Security Policy</a>
</p>

</div>

---

## 2. Project Overview

Ransomware-like activity and runaway file-modifying scripts can overwrite or corrupt dozens of documents within seconds—well before manual intervention or scheduled backups can react. Meanwhile, naive single-metric detectors (such as alerting on high Shannon entropy alone) produce false alarms whenever a user saves ordinary compressed archives (`.zip`, `.gz`) or media files (`.png`, `.mp4`).

**CanaryGuard** is a Linux user-space Operating Systems capstone application that demonstrates how real file-system monitoring, decoy files, process lifecycle control, memory telemetry, and cryptographic verification work together defensively inside a **dedicated sandbox directory (`data/protected/`)**:

- **Real-Time Monitoring:** Uses Python **Watchdog** (`inotify` on native Linux filesystems, with automatic polling fallback on WSL2 `9p` mounts) to capture file creation, modification, move/rename, and deletion events.
- **Canary Tripwires:** Places five synthetic decoy files across the protected directory and records their baseline SHA-256 digests in SQLite; modifications to decoy files are treated as high-signal security events.
- **Multi-Factor Anomaly Detection:** Evaluates modification burst count, event rate, canary hits, and corroborating bounded Shannon entropy together.
- **Tracked Process Containment:** Spawns and tracks its own safe mock simulator (`PID` + OS `create_time`), suspends it with POSIX **`SIGSTOP`** upon threshold breach, inspects `/proc/<pid>/status` (`T (stopped)`), and lets the operator **`SIGCONT`** resume or confirm **`SIGKILL`** termination.
- **Verified Recovery:** Restores damaged sandbox files from a separate snapshot vault (`data/backups/`) and recalculates **256-bit SHA-256** hashes for every restored file.

---

## 3. Feature Highlights

| Capability | Details |
| :--- | :--- |
| **Real-Time File Monitoring** | Producer-Consumer pipeline (`FileMonitor` $\to$ `queue.Queue` $\to$ `EventProcessor`) with `<50 ms` duplicate flush debouncing and `/proc/mounts` backend selection. |
| **Canary / Honeyfile Detection** | Five distinctive decoys (`00_CANARY_admin_credentials_decoy.txt`, payroll CSV, API JSON, research MD, SQL dump) tracked with $O(1)$ path lookup and SHA-256 baseline hashes. |
| **Multi-Factor Anomaly Engine** | Combines burst volume ($\ge 8$ distinct files in `3.0s`), rate ($\ge 5.0\text{ events/sec}$), canary tampering, and `64 KB` bounded Shannon entropy (`>= 7.2 bits/byte` supporting factor only). |
| **Safe Process Containment** | Verifies tracked simulator `PID` + `create_time`, inspects Linux `/proc/<pid>/status` and nice priority, suspends via `SIGSTOP`, resumes via `SIGCONT`, and gates `SIGKILL` behind explicit confirmation. |
| **Memory & Resource Monitoring** | Tracks host RAM (`psutil` + `/proc/meminfo`), CPU load, storage filesystem free space, and **RSS** (Resident Set Size) / **VMS** (Virtual Memory Size) for both the monitor daemon and tracked process. |
| **Backup & SHA-256 Recovery** | Snapshots files separately in `data/backups/`, blocks `../` path traversal, cleans stray attack artifacts on restore, and verifies 100% of restored files via SHA-256. |
| **Activity Logs & Reporting** | Thread-safe SQLite database (`data/canaryguard.db`) using parameterized `?` queries plus a 5-section Next.js operations console with beginner tooltips and an optional collapsible Command Console. |

---

## 4. Dashboard Preview

All seven screenshots below were captured directly from the running CanaryGuard production Next.js frontend (`127.0.0.1:3100`) connected to the live Flask backend (`127.0.0.1:5000`).

### 1. Overview — Active Monitoring & Host Telemetry
![Overview Dashboard showing active monitoring, KPI cards, host RAM/RSS/VMS strip, sandbox controls, and protected file map](docs/screenshots/01-overview-dashboard.png)

### 2. Canary Protection — Decoy Registry & Integrity
![Canary Protection view listing all five decoy files with SHA-256 baseline digests and INTACT status](docs/screenshots/02-canary-protection.png)

### 3. Backup & Recovery — Snapshot Vault Ready
![Backup and Recovery view displaying snapshot timestamp and 105 files hashed with SHA-256](docs/screenshots/03-backup-vault-ready.png)

### 4. Attack Detection & Automatic `SIGSTOP` Containment
![Overview showing Threat Contained banner and 6-point plain-English incident breakdown after SIGSTOP containment](docs/screenshots/04-attack-containment-overview.png)

### 5. Threat Activity — SQLite Incidents & Event Classification
![Threat Activity view separating DETECTED ATTACK events from NORMAL EDIT activity with UNKNOWN PID transparency](docs/screenshots/05-threat-activity.png)

### 6. Process Control — `/proc/<pid>/status`, RSS/VMS & System Memory
![Process Control view displaying suspended simulator PID, /proc state T (stopped), RSS/VMS, nice priority, and host resource telemetry](docs/screenshots/06-process-control.png)

### 7. Verified Restoration — 100% SHA-256 Match
![Backup and Recovery post-restoration report confirming 105 of 105 files restored and SHA-256 verified](docs/screenshots/07-restoration-sha256-verified.png)

---

## 5. System Architecture

### Frontend $\to$ Flask API $\to$ Core OS Modules

```mermaid
flowchart TB
    UI["Next.js Frontend (127.0.0.1:3100)\nOverview • Canary Protection • Threat Activity\nProcess Control • Backup & Recovery"]
    API["Flask API & Controller (127.0.0.1:5000)\ndashboard/routes.py • core/controller.py"]

    UI <-->|"/api/* Rewrite Proxy"| API

    API --> FM["File Monitoring\ncore/file_monitor.py\nWatchdog / inotify / 9p polling"]
    FM -->|"queue.Queue(5000)"| EP["Event Processing & Anomaly Detection\ncore/event_processor.py\ncore/anomaly_detector.py\ncore/entropy_analyzer.py"]

    EP --> CR["Canary File Registry\ncore/canary_manager.py"]
    EP --> PM["Process Management\ncore/process_manager.py\n/proc/<pid> • SIGSTOP / SIGCONT / SIGKILL"]
    EP --> DB[("SQLite Incident Database\ndatabase/db_manager.py\ndata/canaryguard.db")]

    API --> RM["Memory & Resource Monitor\ncore/resource_monitor.py\nRSS / VMS / Host RAM & Storage"]
    API --> BM["Backup Manager (SHA-256)\ncore/backup_manager.py\ndata/backups/"]
    API --> PM
    API --> DB
```

### Process Containment & Recovery Flow

```mermaid
sequenceDiagram
    actor Operator
    participant UI as Next.js UI (:3100)
    participant Ctrl as Flask Controller (:5000)
    participant Sim as simulator/mock_attack.py
    participant Det as FileMonitor + AnomalyDetector
    participant Vault as BackupManager (SHA-256)

    Operator->>UI: Click Simulate Attack
    UI->>Ctrl: POST /api/simulate/attack
    Ctrl->>Sim: Spawn tracked subprocess (record PID + create_time)
    Sim->>Det: Rapid sandbox writes + canary modification
    Det->>Ctrl: Multi-factor CRITICAL verdict
    Ctrl->>Sim: os.kill(PID, SIGSTOP) -> /proc State: T (stopped)
    Operator->>UI: Confirm Terminate (SIGKILL) & Restore Backup
    UI->>Ctrl: POST /api/process/kill & POST /api/restore
    Ctrl->>Sim: os.kill(PID, SIGKILL) + wait() (reap child)
    Ctrl->>Vault: Restore snapshot & recalculate SHA-256 hashes
    Vault-->>UI: Recovery completed (105/105 SHA-256 verified)
```

For full module documentation, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 6. Technology Stack

- **Backend & OS Interfaces:** Python `3.10+` (tested on `3.12.3`), Flask `3.1.3`, Watchdog `7.1.1`, `psutil` `7.2.2`, standard library `sqlite3`, `threading`, `queue`, `subprocess`, `signal`, `hashlib`, `pathlib`, Linux `inotify` and `/proc`.
- **Frontend:** Next.js `15.2+` (App Router), React `19`, TypeScript `5.7`, Tailwind CSS `3.4`, Framer Motion `12`, Lucide React.
- **Automation & CI:** Bash diagnostic/launcher scripts (`scripts/`), Python `unittest` suite, GitHub Actions (`ubuntu-latest`).

---

## 7. Project Structure

```text
CanaryGuard_OS_Capstone_Project/
├── .github/workflows/ci.yml        # Automated Python & Next.js CI workflow
├── .editorconfig                   # Shared editor formatting rules
├── .env.example                    # Optional localhost host/port overrides
├── .gitattributes                  # Consistent LF line endings for scripts & source
├── .gitignore                      # Excludes .venv, node_modules, .next, caches & runtime data/
├── app.py                          # Flask API entry point (127.0.0.1:5000)
├── config.py                       # Sandbox boundaries, canary specs & detection thresholds
├── requirements.txt                # Pinned Python dependencies
├── CONTRIBUTING.md                 # Contribution & code safety guidelines
├── SECURITY.md                     # Academic scope & built-in containment safety model
├── core/
│   ├── anomaly_detector.py         # Sliding-window multi-factor detector
│   ├── backup_manager.py           # Isolated snapshot vault & SHA-256 restore verification
│   ├── canary_manager.py           # Decoy honeyfile deployment & SHA-256 verification
│   ├── controller.py               # Central service facade & event-invalidated telemetry cache
│   ├── entropy_analyzer.py         # Bounded 64 KB Shannon entropy calculator
│   ├── event_processor.py          # Queue consumer worker & flush debouncer
│   ├── file_monitor.py             # Watchdog producer (/proc/mounts + inotify / 9p fallback)
│   ├── folder_setup.py             # 100-file sandbox initializer & path-traversal guard
│   ├── process_manager.py          # Tracked PID + create_time, /proc reader & POSIX signals
│   └── resource_monitor.py         # System RAM/CPU, storage & daemon RSS/VMS telemetry
├── database/
│   └── db_manager.py               # Thread-safe parameterized SQLite persistence
├── dashboard/
│   └── routes.py                   # Flask JSON REST API endpoints
├── simulator/
│   ├── mock_attack.py              # Harmless sandbox-verified rapid file modifier
│   └── normal_activity.py          # Benign single-file edit helper
├── frontend/
│   ├── next.config.ts              # Proxies /api/* -> http://127.0.0.1:5000/api/*
│   ├── package.json & package-lock.json
│   ├── tailwind.config.ts & tsconfig.json
│   └── src/
│       ├── app/                    # layout.tsx, icon.svg, globals.css & page.tsx
│       ├── components/             # 5 section views, Command Console, Modals & Tooltips
│       └── types/canaryguard.ts    # TypeScript domain & Flask API interfaces
├── scripts/
│   ├── start_backend.sh            # Linux bash backend launcher
│   └── inspect_os_state.sh         # Live /proc, mount & sha256sum diagnostic script
├── sample-data/                    # Reproducible sample inputs & verified SHA-256 manifest
├── docs/
│   ├── assets/canaryguard-banner.svg
│   ├── report/TECHNICAL_REPORT.md  # Complete 17-section university capstone report
│   ├── sample-traces/              # Captured API JSON, unit test & Linux /proc traces
│   ├── screenshots/                # 7 verified screenshots of the live application
│   ├── ARCHITECTURE.md
│   └── DEMO_GUIDE.md
└── tests/
    ├── test_entropy.py
    ├── test_backup.py
    ├── test_detection.py
    ├── test_api_and_resources.py
    └── benchmark_demo.py
```

---

## 8. Prerequisites

- **Linux Environment:** Ubuntu `22.04` / `24.04` LTS (native Linux or **WSL2 Ubuntu** on Windows).
  - *Platform Note:* Linux `/proc` virtual files and POSIX job-control signals (`SIGSTOP`, `SIGCONT`, `SIGKILL`) are Linux kernel interfaces and are **not** identically supported natively on Windows outside WSL2.
- **Python:** `3.10+` with `python3-venv`.
- **Node.js & npm:** Node.js `20+` or `22+` with `npm`.

---

## 9. Installation

### 1. Clone the Repository

```bash
git clone https://github.com/pratyush-max/CanaryGuard_OS_Capstone_Project.git
cd CanaryGuard_OS_Capstone_Project
```

### 2. Install Python Backend Dependencies (Ubuntu / WSL2)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Install Frontend Dependencies

```bash
cd frontend
npm ci
```

---

## 10. Running the Application

Run the Python backend and Next.js frontend in two separate terminals:

### Terminal 1 — Start the Python Flask Backend (`http://127.0.0.1:5000`)

```bash
source .venv/bin/activate
python app.py
```

*(Or use the helper script: `bash scripts/start_backend.sh`.)*

### Terminal 2 — Start the Next.js Dashboard (`http://127.0.0.1:3100`)

For university demonstrations (recommended, no dev indicator overlay):

```bash
cd frontend
npm run build
npm run start
```

For local UI development with hot reload:

```bash
cd frontend
npm run dev
```

Open **`http://127.0.0.1:3100`** in your browser. Next.js forwards all `/api/*` requests directly to **`http://127.0.0.1:5000/api/*`**.

---

## 11. How to Demonstrate

Follow this 10-step live evaluation sequence (full viva notes in [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md)):

1. **Initialize Sandbox:** Click **Initialize Sandbox** on **Overview** and confirm $\to$ creates `100` sample files + `5` canary decoys in `data/protected/`.
2. **Start Monitoring:** Confirm **Monitoring Status** reads `Active` (or click **Start Monitoring**).
3. **Create Backup:** Click **Create Backup** $\to$ saves `105` files to `data/backups/snapshot/` with SHA-256 digests.
4. **Perform a Normal File Edit:** Click **Test Normal Edit** $\to$ modifies `sample_001.txt` normally; verify **Security Incidents** remains `0`.
5. **Run Safe Attack Simulator:** Click **Simulate Attack** $\to$ spawns `simulator/mock_attack.py` inside the sandbox.
6. **Observe Detection & `SIGSTOP` Suspension:** Watch **Overview** switch to **Threat Contained — Tracked Simulator Suspended (SIGSTOP)** with the 6-point explanation box.
7. **Inspect Event & Incident Logs:** Open **Threat Activity** to review the multi-factor detection reasons, canary hit, entropy reading, and event classification.
8. **Manage the Tracked Process:** Open **Process Control** to inspect `/proc/<pid>/status` (`T (stopped)`), `RSS`/`VMS` memory, and nice priority; optionally test **Resume Process (SIGCONT)** or click **Terminate Process (SIGKILL)** and confirm termination.
9. **Restore Backup:** Open **Backup & Recovery**, click **Restore Backup**, and confirm restoration.
10. **Verify SHA-256 Integrity:** Confirm **LAST RESTORE VERIFICATION** reports `Recovery completed — 100% SHA-256 Verified` (`105 / 105` files verified, `0` failed).

---

## 12. Sample Inputs and Outputs

Reproducible sample fixtures live in [sample-data/](sample-data/), and captured live execution traces live in [docs/sample-traces/](docs/sample-traces/):

- **Sample Input Fixtures:** `sample-data/sample_001_lecture_notes.txt`, `sample_002_lab_scores.csv`, `sample_003_service_profile.json`, `00_CANARY_admin_credentials_decoy.txt`, and `sample_backup_manifest.json`.
- **Live Linux OS Inspection Trace:** [docs/sample-traces/03-linux-os-inspection-trace.txt](docs/sample-traces/03-linux-os-inspection-trace.txt) captured via `bash scripts/inspect_os_state.sh` while `mock_attack.py` was paused in kernel state `T (stopped)`:
  ```text
  --- PID 118338 ---
  Cmdline : ./.venv/bin/python ./simulator/mock_attack.py --target-dir ./data/protected --max-files 60 --delay 0.04
  Name:   python
  State:  T (stopped)
  Pid:    118338
  Threads:        1
  VmSize:    34484 kB
  VmRSS:     13712 kB
  ```
- **API Containment Trace:** [docs/sample-traces/01-api-status-containment-trace.json](docs/sample-traces/01-api-status-containment-trace.json) (`GET /api/status` JSON captured during active containment).
- **Unit Test Trace:** [docs/sample-traces/02-unit-test-execution-trace.txt](docs/sample-traces/02-unit-test-execution-trace.txt).

---

## 13. Testing

Run all automated checks locally:

```bash
# 1. Python backend unit & integration suite (20 tests)
./.venv/bin/python -m unittest discover -s tests -p "test_*.py" -v

# 2. Frontend TypeScript validation & production build
cd frontend
npx tsc --noEmit
npm run build
```

### Verified Test Results

- **Python Backend Suite (`unittest`):** **`20 / 20` tests passed (`OK` in `1.652s`)** across `test_entropy.py`, `test_backup.py`, `test_detection.py`, and `test_api_and_resources.py` (covering valid/invalid inputs, missing/corrupted backups, duplicate event debouncing, `ResourceMonitor` RSS/VMS telemetry, `SIGSTOP`/`SIGCONT`/`SIGKILL` gates, parameterized SQLite, and live `inotify` pipeline).
- **TypeScript & Production Build:** `npx tsc --noEmit` (**0 errors**) and `npm run build` (**succeeded cleanly**).
- **Integrated Live Workflow & Responsive Audit:** All 11 end-to-end API/UI checks passed (`105/105` SHA-256 verified) with **0 horizontal overflow** across `1920×1080`, `1440×900`, `1366×768`, `768×1024`, and `390×844` viewports.

---

## 14. Performance Analysis

Measured via `tests/benchmark_demo.py` on **Ubuntu 24.04 LTS (WSL2 Kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.12.3`, 20 logical CPU threads)** monitoring `105` files (`40 ms` simulator inter-file delay):

| Metric | Native Linux `ext4` (`inotify`) | WSL2 Mounted Drive (`9p` Polling) |
| :--- | :--- | :--- |
| **Observer Backend** | `inotify (ext4)` | `polling (9p mount fallback)` |
| **Idle CPU Overhead** | `0.00%` | `0.16%` |
| **Normal Edit False Alerts** | `0` | `0` |
| **Detection Latency (1st Event $\to$ Freeze)** | `207.75 ms` | `264.59 ms` |
| **Files Modified Before `SIGSTOP` Freeze** | `6 / 105` *(99 untouched)* | `20 / 105` *(85 untouched)* |
| **Restored & SHA-256 Verified** | `105 / 105 (100.0%)` | `105 / 105 (100.0%)` |

*Note: Metrics reflect measured runs under the test environment above and are not guaranteed across arbitrary hardware or I/O workloads.*

---

## 15. OS Concepts Demonstrated

| Operating Systems Concept | Implemented Feature |
| :--- | :--- |
| **VFS & Kernel Event Notification (`inotify`)** | `FileMonitor` observes file creations, modifications, moves, and deletes without busy-wait polling on native Linux `ext4`. |
| **Producer-Consumer Synchronization** | Bounded `queue.Queue(5000)` and non-nested `threading.Lock` mutexes decouple watcher callbacks from entropy/SQLite processing and avoid circular-wait deadlocks. |
| **Process Lifecycle & POSIX Signals** | Tracks subprocess `PID` + `create_time`; dispatches `SIGSTOP` (`T (stopped)`), `SIGCONT`, and confirmation-gated `SIGKILL` + `wait()` zombie reaping. |
| **Virtual File System (`/proc`)** | Reads `/proc/<pid>/status`, `/proc/<pid>/cmdline`, `/proc/<pid>/io`, `/proc/<pid>/fd`, `/proc/meminfo`, `/proc/loadavg`, and `/proc/mounts`. |
| **Physical vs. Virtual Memory (`RSS` & `VMS`)** | `ResourceMonitor` and `ProcessManager` expose live `RSS` (physical RAM pages) and `VMS` (mapped virtual address space) alongside `nice` CPU priority. |
| **Storage Integrity Verification** | Separate snapshot vault + canonical path containment (`is_relative_to`) + 256-bit SHA-256 verification. |

---

## 16. Limitations and Safety

- **Academic User-Space Prototype:** CanaryGuard is an educational university project, **not** a kernel security module, syscall tracer, antivirus, or production ransomware prevention system.
- **External PID Attribution (`UNKNOWN PID`):** Linux `inotify` does not include the writer PID on file events; external processes that close files before `/proc/<pid>/fd` scanning completes are reported honestly as `UNKNOWN PID` and are **never** suspended automatically.
- **Tracked-Only Containment:** Automatic `SIGSTOP` suspension applies strictly to verified child processes spawned and tracked by CanaryGuard.
- **Entropy Heuristic:** High Shannon entropy alone does not prove ransomware and never triggers containment on its own.
- **Safe Sandbox Simulation:** `simulator/mock_attack.py` uses generated sample files only, contains no real encryption, and aborts without `.canaryguard_sandbox`.

---

## 17. Future Improvements

- Kernel-space writer PID attribution via Linux `fanotify` or eBPF LSM tracepoints (`CAP_SYS_ADMIN`).
- Whole-tree process containment via Linux `cgroup v2` (`cgroup.freeze`) or `killpg()`.
- Immutable off-sandbox backup storage under a dedicated Linux service account or copy-on-write snapshots (`btrfs` / `zfs`).

---

## 18. Contributors and Acknowledgements

- **Repository Maintainer:** [@pratyush-max](https://github.com/pratyush-max)
- Developed as a **University Operating Systems Capstone Project**. Detailed technical analysis is available in [docs/report/TECHNICAL_REPORT.md](docs/report/TECHNICAL_REPORT.md).

---

## 19. License

No `LICENSE` file has been added to this repository yet. All rights remain reserved by the repository owner until an explicit open-source license (such as MIT or Apache-2.0) is chosen and committed.
