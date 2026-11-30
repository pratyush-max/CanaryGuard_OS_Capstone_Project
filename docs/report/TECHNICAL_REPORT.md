# CanaryGuard — University Operating Systems Capstone Technical Report

---

## 1. Title Page

- **Project Title:** CanaryGuard: Real-Time Linux File-System Threat Detection and Process Containment
- **Repository:** `https://github.com/pratyush-max/CanaryGuard_OS_Capstone_Project`
- **Author / Maintainer:** `@pratyush-max`
- **Target Operating System:** Ubuntu Linux 22.04 / 24.04 LTS (Native Linux & WSL2 Ubuntu)
- **Technology Stack:** Python 3.12, Flask 3.1, Watchdog 7.1, `psutil` 7.2, SQLite 3, Next.js 15, TypeScript 5.7, Tailwind CSS 3.4
- **Document Type:** University Operating Systems Capstone Technical Report

---

## 2. Abstract

Ransomware and destructive mass-file-modification programs can corrupt hundreds of user documents within seconds by traversing directories and overwriting files faster than manual intervention or scheduled backups can respond. **CanaryGuard** is an educational, user-space Linux security prototype built to demonstrate how Operating Systems primitives—kernel file-system event notifications (`inotify`), the `/proc` virtual file system, POSIX job-control signals (`SIGSTOP`, `SIGCONT`, `SIGKILL`), producer-consumer thread synchronization, and cryptographic SHA-256 checksums—work together in a real-time detection, containment, and recovery pipeline. Confined strictly inside a dedicated sandbox directory (`data/protected/`), CanaryGuard deploys five decoy canary files, evaluates a multi-factor sliding-window anomaly model (burst volume, modification rate, canary hits, and corroborating Shannon entropy), suspends its tracked simulator subprocess via `SIGSTOP`, and verifies 100% byte-for-byte file restoration from an isolated snapshot vault (`data/backups/`).

---

## 3. Problem Statement

Traditional periodic backups recover files only after damage has finished, whereas single-factor heuristic detectors (such as alerting on high Shannon entropy alone) trigger false positives whenever users save ordinary compressed archives (`.zip`, `.gz`) or media files (`.png`, `.mp4`). Furthermore, university Operating Systems students rarely see how process lifecycles, memory metrics (`RSS`/`VMS`), concurrency safety, storage integrity, and Linux VFS notifications integrate inside one observable application. CanaryGuard addresses this gap with an explainable, safe, end-to-end defensive prototype.

---

## 4. Objectives

1. **Isolated Sandbox Monitoring:** Monitor a dedicated folder of 100 generated sample files and 5 canary decoys without ever touching `$HOME` or requiring `sudo`.
2. **Producer-Consumer Event Pipeline:** Decouple Watchdog `inotify` / `PollingObserver` file callbacks from entropy calculation and SQLite writes using a bounded `queue.Queue`.
3. **Explainable Multi-Factor Detection:** Combine canary decoy hits, burst modification counts, event frequency, and bounded `64 KB` Shannon entropy without relying on entropy alone.
4. **Safe Process Containment & Resource Inspection:** Track child simulator processes by `PID` + `create_time`, inspect `/proc/<pid>/status` and memory (`RSS` / `VMS` / nice priority), suspend via `SIGSTOP`, resume via `SIGCONT`, and require explicit confirmation for `SIGKILL`.
5. **SHA-256 Verified Recovery:** Restore damaged files from a separate backup snapshot and verify every file's 256-bit SHA-256 digest post-restoration.

---

## 5. Existing System vs. Proposed System

| Aspect | Existing / Naive Approaches | Proposed System (CanaryGuard) |
| :--- | :--- | :--- |
| **Detection Signal** | Single-factor entropy checks or static signature scanning | Multi-factor sliding window (canary tripwires + burst count + rate + corroborating Shannon entropy) |
| **Containment Action** | Immediate blind `kill -9` or alert-only logging | Reversible `SIGSTOP` pause on verified tracked subprocesses, `/proc` inspection, and confirmation-gated `SIGKILL` |
| **External PID Honesty** | Often guesses or hides attribution limitations | Clearly distinguishes Confirmed tracked subprocess PIDs from `UNKNOWN PID` external writes |
| **Recovery Verification** | Plain file copy without checksum audit | Separate snapshot vault + path-traversal validation + post-restore SHA-256 hash verification |
| **Observability** | Command-line logs only | 5-section Next.js dashboard (Overview, Canary Protection, Threat Activity, Process Control, Backup & Recovery) |

---

## 6. System Requirements

- **Operating System:** Ubuntu Linux 22.04 / 24.04 LTS (native or WSL2 Ubuntu for `/proc` and POSIX signals).
- **Python Runtime:** Python 3.10+ (`Flask==3.1.3`, `watchdog==7.1.1`, `psutil==7.2.2`, standard library `sqlite3`, `threading`, `queue`, `signal`, `hashlib`).
- **Node.js Runtime:** Node.js 20+ / 22+ (`next==15.2.0`, `react==19.0.0`, `typescript==5.7.3`, `tailwindcss`, `framer-motion`, `lucide-react`).
- **Hardware:** Standard 2+ core laptop/desktop, 2 GB RAM, <100 MB free disk space.

---

## 7. Architecture and Module Design

CanaryGuard organizes its core OS responsibilities into clean, single-purpose modules:

```mermaid
flowchart TB
    UI["Next.js Dashboard (127.0.0.1:3100)"] <-->|"/api/* Proxy"| API["Flask API (127.0.0.1:5000)\ndashboard/routes.py"]
    API --> CTRL["CanaryGuardController\ncore/controller.py"]
    CTRL --> FM["Storage / FileMonitor\ncore/file_monitor.py"]
    FM -->|"queue.Queue(5000)"| EP["EventProcessor\ncore/event_processor.py"]
    EP --> CM["CanaryManager\ncore/canary_manager.py"]
    EP --> EA["EntropyAnalyzer\ncore/entropy_analyzer.py"]
    EP --> AD["AnomalyDetector\ncore/anomaly_detector.py"]
    AD --> PM["ProcessManager\ncore/process_manager.py"]
    CTRL --> RM["ResourceMonitor\ncore/resource_monitor.py"]
    CTRL --> BM["BackupManager\ncore/backup_manager.py"]
    EP --> DB[("DatabaseManager\ndatabase/db_manager.py")]
```

1. **Process Management Module (`core/process_manager.py`):** Launches and tracks `simulator/mock_attack.py` (`PID` + `create_time`), reads `/proc/<pid>/status` (`State`, `VmRSS`, `VmSize`, `Threads`, `PPid`), collects CPU % and `nice` priority, and enforces `SIGSTOP` / `SIGCONT` / confirmed `SIGKILL` + `wait()` zombie reaping.
2. **Memory & Resource Monitoring Module (`core/resource_monitor.py`):** Reads host RAM (`MemTotal`, `MemAvailable` via `/proc/meminfo` & `psutil`), host CPU load, monitor daemon **RSS** (Resident Set Size) and **VMS** (Virtual Memory Size), thread count, and storage filesystem free space.
3. **Storage, Monitoring & Recovery Module (`core/file_monitor.py`, `core/backup_manager.py`, `core/folder_setup.py`):** Inspects `/proc/mounts` to select `inotify` vs `9p` polling, enforces `ensure_within_directory()` path containment, snapshots files separately, and verifies 100% SHA-256 recovery.
4. **Deadlock & Resource-Safety Design:** Every subsystem uses a single non-nested `threading.Lock` (`db._lock`, `detector._lock`, `process_manager._lock`, `backup_manager._lock`) and communicates across threads through a bounded `queue.Queue(maxsize=5000)`, eliminating circular wait conditions.
5. **Reporting & Persistence Module (`database/db_manager.py`, `dashboard/routes.py`):** Persists incident history and canary registries in SQLite using parameterized `?` queries.

---

## 8. Operating Systems Concepts Used

| OS Concept | CanaryGuard Implementation |
| :--- | :--- |
| **Linux VFS & `inotify`** | `FileMonitor` subscribes to inode events (`IN_CREATE`, `IN_MODIFY`, `IN_DELETE`, `IN_MOVED`) on native `ext4` and inspects `/proc/mounts` for `9p` fallback. |
| **Producer-Consumer Synchronization** | Non-blocking Watchdog producer enqueues `FileEventRecord` items into a thread-safe `queue.Queue`; a background daemon consumer thread drains and processes them. |
| **Process Lifecycle & POSIX Signals** | `SIGSTOP` transitions the tracked child to kernel state `T (stopped)`; `SIGCONT` resumes scheduling; `SIGKILL` + `wait()` terminates and reaps the exit status without creating a zombie (`Z`). |
| **`/proc` Virtual Filesystem** | Parses `/proc/<pid>/status`, `/proc/<pid>/cmdline`, `/proc/<pid>/io`, `/proc/<pid>/fd`, `/proc/meminfo`, `/proc/loadavg`, and `/proc/mounts`. |
| **Virtual vs Physical Memory (`VMS` / `RSS`)** | Tracks and explains both `RSS` (physical RAM pages mapped) and `VMS` (total virtual address space mapped) for the monitor daemon and tracked process. |
| **Cryptographic File Integrity** | Uses SHA-256 digests before testing and recalculates them after restoration to guarantee byte-for-byte recovery. |

---

## 9. Implementation Details

- **Multi-Factor Anomaly Thresholds (`config.py`):** Sliding window = `3.0s`; burst threshold = `8` distinct files; rate threshold = `5.0 events/sec` across `>= 6` distinct files; corroborating Shannon entropy threshold = `7.2 bits/byte` (with `64 KB` bounded sampling).
- **Self-Event Suppression (`core/controller.py`):** Stops and restarts the file-monitor observer cleanly around `initialize_environment()` and `restore_files()` while draining the event queue so CanaryGuard never alerts on its own administrative file writes.
- **Bash Integration (`scripts/`):** `scripts/start_backend.sh` and `scripts/inspect_os_state.sh` automate Linux environment validation, `/proc/meminfo` & `/proc/<pid>/status` inspection, and `sha256sum` checks.

---

## 10. Application Screenshots

1. **Overview — Active Monitoring:** ![Overview](../screenshots/01-overview-dashboard.png)
2. **Canary Protection:** ![Canary Protection](../screenshots/02-canary-protection.png)
3. **Backup Vault Ready:** ![Backup Vault Ready](../screenshots/03-backup-vault-ready.png)
4. **Attack Detection & Containment:** ![Attack Detection](../screenshots/04-attack-containment-overview.png)
5. **Threat Activity & Event Log:** ![Threat Activity](../screenshots/05-threat-activity.png)
6. **Process Control (`/proc` + RSS/VMS + `SIGSTOP`):** ![Process Control](../screenshots/06-process-control.png)
7. **Backup Restoration & SHA-256 Verification:** ![Restore Verified](../screenshots/07-restoration-sha256-verified.png)

---

## 11. Sample Inputs and Outputs

- **Reproducible Sample Inputs (`sample-data/`):** `sample_001_lecture_notes.txt`, `sample_002_lab_scores.csv`, `sample_003_service_profile.json`, `00_CANARY_admin_credentials_decoy.txt`, and `sample_backup_manifest.json` (verified with `sha256sum`).
- **Captured Output Traces (`docs/sample-traces/`):**
  - `01-api-status-containment-trace.json` — Live `/api/status` JSON captured while the mock simulator was suspended (`T (stopped)`).
  - `02-unit-test-execution-trace.txt` — Full `unittest -v` execution log (20/20 passing).
  - `03-linux-os-inspection-trace.txt` — Live output of `scripts/inspect_os_state.sh` showing `/proc/meminfo`, `/proc/loadavg`, and `/proc/<pid>/status` of both `app.py` and paused `mock_attack.py`.

---

## 12. Testing and Test Results

| Test Suite | Command | Result |
| :--- | :--- | :--- |
| **Python Backend Suite** (`test_entropy.py`, `test_backup.py`, `test_detection.py`, `test_api_and_resources.py`) | `./.venv/bin/python -m unittest discover -s tests -p "test_*.py" -v` | **20 / 20 tests passed (`OK`)** |
| **TypeScript Static Validation** | `npx tsc --noEmit` | **Passed (0 errors)** |
| **Next.js Production Build** | `npm run build` | **Compiled cleanly (0 errors)** |
| **Live Integrated E2E Workflow** | Next.js (`127.0.0.1:3100`) $\to$ Flask (`127.0.0.1:5000`) | **All 11 checks passed (`105/105` SHA-256 verified)** |
| **Responsive Viewport Audit** | Headless Chrome CDP across `1920×1080`, `1440×900`, `1366×768`, `768×1024`, `390×844` | **0 horizontal overflow across all 5 viewports** |

---

## 13. Performance Analysis

Measured via `tests/benchmark_demo.py` on **Ubuntu 24.04 LTS (WSL2 Kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.12.3`, 20 logical CPU threads)** monitoring `105` files (`40 ms` simulator delay):

| Metric | Native Linux `ext4` (`inotify`) | WSL2 Mounted Drive (`9p` Polling) |
| :--- | :--- | :--- |
| **Observer Backend** | `inotify (ext4)` | `polling (9p mount fallback)` |
| **Idle CPU Usage** | `0.00%` | `0.16%` |
| **Normal Edit False Alarms** | `0` | `0` |
| **Detection Latency (1st Event $\to$ Freeze)** | `207.75 ms` | `264.59 ms` |
| **Files Modified Before `SIGSTOP`** | `6 / 105` *(99 untouched)* | `20 / 105` *(85 untouched)* |
| **Restored & SHA-256 Verified** | `105 / 105 (100.0%)` | `105 / 105 (100.0%)` |

*Analysis:* Kernel `inotify` on native Linux `ext4` avoids directory `stat()` polling overhead, yielding `~0.00%` idle CPU and stopping the burst in `6` files compared to `20` files over the cross-OS WSL2 `9p` bridge.

---

## 14. Limitations

1. Standard Linux `inotify` does not provide writer PIDs; fast external `open() -> write() -> close()` operations close their file descriptors before `/proc/<pid>/fd` scanning completes (`UNKNOWN PID`).
2. CanaryGuard operates strictly in user space without root hooks and is an academic prototype, not a replacement for production endpoint security or immutable off-host backups.
3. High Shannon entropy occurs in compressed files as well as encrypted data, so entropy is never used alone.

---

## 15. Conclusion

CanaryGuard successfully integrates real Linux file-system monitoring, decoy tripwires, memory/resource inspection, safe `SIGSTOP`/`SIGCONT`/`SIGKILL` containment, parameterized SQLite logging, and 100% SHA-256 verified backup recovery into a responsive, beginner-friendly cybersecurity application ready for university evaluation.

---

## 16. Future Scope

- Kernel-level writer PID attribution using Linux `fanotify` or eBPF LSM hooks (`CAP_SYS_ADMIN`).
- Atomic process-tree suspension using Linux `cgroup v2` (`cgroup.freeze`) or `killpg()`.
- Read-only backup isolation using dedicated service accounts or copy-on-write snapshots (`btrfs` / `zfs`).

---

## 17. References

1. Linux Programmer's Manual — `inotify(7)`, `proc(5)`, `signal(7)`, `waitpid(2)`.
2. Silberschatz, Galvin, Gagne — *Operating System Concepts* (Processes, Synchronization, Deadlocks, File-System Interface).
3. Python Software Foundation — `sqlite3`, `hashlib`, `subprocess`, `queue`, and `threading` Standard Library Documentation.
4. `watchdog` Python Library & `psutil` Process/System Utilities Documentation.
