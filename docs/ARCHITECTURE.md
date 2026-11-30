# CanaryGuard System Architecture

CanaryGuard is a modular user-space Linux file-system monitoring, decoy detection, process containment, and backup recovery application. It pairs a **Python 3 / Flask** backend with a **Next.js (App Router) + TypeScript** frontend dashboard.

---

## 1. High-Level Data Flow

```mermaid
flowchart TB
    UI["Next.js Dashboard (127.0.0.1:3100)\nOverview • Canary Protection • Threat Activity\nProcess Control • Backup & Recovery"]
    PROXY["Next.js Rewrite Proxy (/api/*)"]
    ROUTES["Flask API Blueprint (127.0.0.1:5000)\ndashboard/routes.py"]
    CTRL["CanaryGuardController\ncore/controller.py"]

    UI <--> PROXY <--> ROUTES <--> CTRL

    subgraph Sandbox["Dedicated Sandbox (data/)"]
        PROT["data/protected/\n100 Sample Files + 5 Canary Decoys"]
        SNAP["data/backups/\nsnapshot/ + manifest.json (SHA-256)"]
        CANREF["data/canaries/\nReference Decoy Copies"]
        DB[("data/canaryguard.db\nSQLite3 (incidents, canary_files)")]
    end

    SIM["simulator/mock_attack.py\nTracked Child Subprocess"] -->|"Rapid Writes"| PROT

    subgraph Pipeline["Producer-Consumer Detection Pipeline"]
        FM["FileMonitor (Producer)\ncore/file_monitor.py\ninotify / 9p PollingObserver"]
        Q[["queue.Queue (maxsize=5000)"]]
        EP["EventProcessor (Consumer)\ncore/event_processor.py"]
        CM["CanaryManager\ncore/canary_manager.py"]
        EA["EntropyAnalyzer\ncore/entropy_analyzer.py"]
        AD["AnomalyDetector\ncore/anomaly_detector.py"]
    end

    PROT -->|"Filesystem Events"| FM --> Q --> EP
    EP --> CM
    EP --> EA
    EP --> AD

    PM["ProcessManager\ncore/process_manager.py\n/proc/<pid> + SIGSTOP / SIGCONT / SIGKILL"]
    BM["BackupManager\ncore/backup_manager.py\nSnapshot & SHA-256 Verification"]

    AD -->|"Suspicious Verdict"| PM
    PM -->|"POSIX Signals"| SIM
    EP -->|"Parameterized SQL"| DB
    CTRL --> BM
    BM <--> SNAP
    BM -->|"Verified Restore"| PROT
    CM <--> CANREF
    CM <--> DB
```

---

## 2. Backend Module Reference

| File | Responsibility |
| :--- | :--- |
| `app.py` | Flask application factory, startup banner, automatic monitoring activation, and localhost (`127.0.0.1:5000`) binding. |
| `config.py` | Central configuration for `data/` paths, `.canaryguard_sandbox` marker constants, canary file definitions, queue bounds, and detection thresholds. |
| `core/controller.py` | `CanaryGuardController` facade coordinating initialization, monitoring start/stop, backups, restorations, simulations, process controls, and event-invalidated status caching. |
| `core/folder_setup.py` | Creates/resets `data/protected/` with 100 sample files across 10 extensions (`.txt`, `.csv`, `.json`, `.md`, `.log`, `.py`, `.html`, `.xml`, `.ini`, `.yaml`) and enforces `ensure_within_directory()` path-traversal checks. |
| `core/canary_manager.py` | Deploys 5 decoy files into `data/protected/`, saves clean copies in `data/canaries/`, stores SHA-256 hashes in SQLite, and performs $O(1)$ path lookups. |
| `core/file_monitor.py` | Watchdog **Producer** thread. Inspects `/proc/mounts` to select `Observer` (Linux `inotify`) on native Linux filesystems (`ext4`, `xfs`, `btrfs`, `tmpfs`) and `PollingObserver` on virtual/network mounts (`9p` on WSL2 `/mnt/*`, `nfs`, `cifs`). |
| `core/event_processor.py` | Background **Consumer** thread draining `queue.Queue`. Coalesces duplicate `<50 ms` modify flushes, computes bounded entropy, runs multi-factor anomaly evaluation, triggers containment, and writes SQLite incidents. |
| `core/anomaly_detector.py` | Sliding-window (`3.0s`) detector combining canary file activity, distinct modified file count ($\ge 8$), event rate ($\ge 5.0\text{ events/sec}$ across $\ge 6$ files), and corroborating Shannon entropy. |
| `core/entropy_analyzer.py` | Calculates byte-level Shannon entropy ($0.0\text{–}8.0\text{ bits/byte}$) reading at most `64 KB` per file (head/middle/tail slicing for larger files) with an `(mtime_ns, size)` cache. |
| `core/process_manager.py` | Spawns and tracks `simulator/mock_attack.py` by PID + OS `create_time`, inspects `/proc/<pid>/status` (`VmRSS`, `VmSize`) and `/proc/<pid>/io`, collects CPU % and `nice` priority, sends `SIGSTOP` / `SIGCONT` / confirmed `SIGKILL` (`wait()` reaping), and performs read-only best-effort `/proc/<pid>/fd` checks when no tracked simulator is active. |
| `core/resource_monitor.py` | Collects host RAM (`/proc/meminfo` & `psutil`), host CPU, monitor daemon **RSS** & **VMS**, thread count, and storage filesystem free space. |
| `core/backup_manager.py` | Copies protected files to `data/backups/snapshot/`, writes `data/backups/manifest.json` with original SHA-256 hashes, removes unauthorized stray files on restore, and verifies every restored file's SHA-256 hash. |
| `database/db_manager.py` | Thread-safe `sqlite3` persistence layer (`incidents` and `canary_files` tables) using `threading.Lock` and parameterized `?` queries. |
| `dashboard/routes.py` | Flask Blueprint exposing `/api/status`, `/api/initialize`, `/api/monitor/start`, `/api/monitor/stop`, `/api/backup`, `/api/restore`, `/api/simulate/normal`, `/api/simulate/attack`, `/api/process/resume`, and `/api/process/kill`. |
| `simulator/mock_attack.py` | Harmless subprocess test harness that verifies `.canaryguard_sandbox` before writing synthetic header + random bytes to generated sandbox files. |
| `simulator/normal_activity.py` | Appends a benign text note to one ordinary `.txt` file to verify normal activity produces no alert. |

---

## 3. Frontend Component Architecture (`frontend/`)

The Next.js App Router frontend in `frontend/` uses `next.config.ts` `rewrites()` to proxy `/api/:path*` to `http://127.0.0.1:5000/api/:path*`.

| Component | Purpose |
| :--- | :--- |
| `src/app/page.tsx` | Main state coordinator: 1-second `/api/status` polling, synchronous `busyRef` duplicate-request guard, session-scoped boot state, toast notifications, and section routing. |
| `src/components/SystemBootSequence.tsx` | Automatic `~1.8s` startup sequence with `Skip Animation` button, `sessionStorage` persistence, and `prefers-reduced-motion` bypass. |
| `src/components/KernelHeader.tsx` | Top bar displaying API connection state, monitoring status, collapsible Command Console toggle, and the 5 primary navigation sections. |
| `src/components/OverviewSection.tsx` | Security status posture, 6-point structured incident explanation, 5 KPI cards, primary sandbox controls, Protected File Map, and recent File System Event Log. |
| `src/components/CanaryProtectionSection.tsx` | Lists all 5 decoy files, SHA-256 baseline digests, protection state, last observed event, detection explanation, and `Reinitialize Sandbox` trigger. |
| `src/components/ThreatActivitySection.tsx` | SQLite incident log table and filterable (`ALL` / `SUSPICIOUS` / `NORMAL`) File System Event Log with `UNKNOWN PID` attribution explanation. |
| `src/components/ProcessControlSection.tsx` | Tracked subprocess status (`Running`, `Suspended`, `Terminated`, `No Active Process`), `/proc/<pid>/status` telemetry, `Resume Process (SIGCONT)`, and `Terminate Process (SIGKILL)`. |
| `src/components/BackupRecoverySection.tsx` | Separated Backup Snapshot metrics vs. Last Restore Verification SHA-256 report. |
| `src/components/IntrusionOverlay.tsx` | Confirmation modals for **Initialize Sandbox**, **Terminate Process (`SIGKILL`)**, and **Restore Backup**. |
| `src/components/RootTerminal.tsx` | Optional collapsible **Command Console** supporting verified backend shortcut commands. |
| `src/components/ui/HudPanel.tsx` & `InfoTooltip.tsx` | Reusable card frame and accessible hover/focus/click educational tooltips. |
