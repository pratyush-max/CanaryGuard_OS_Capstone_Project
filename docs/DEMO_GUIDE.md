# CanaryGuard — University Presentation & Demonstration Guide

This guide walks through a complete, repeatable live demonstration of **CanaryGuard** for faculty evaluations, lab reviews, and viva examinations.

> **Safety Note:** Every step below operates strictly inside `data/protected/` and `data/backups/`. No root (`sudo`) access is required, and no files outside the project's `data/` directory are ever modified.

---

## Pre-Demo Checklist

1. **Terminal 1 (Linux / WSL2 Ubuntu) — Start the Flask Backend:**
   ```bash
   source .venv/bin/activate
   python app.py
   ```
   Confirm it binds to `http://127.0.0.1:5000`.

2. **Terminal 2 — Start the Next.js Production Dashboard:**
   ```bash
   cd frontend
   npm run build
   npm run start
   ```
   Open **`http://127.0.0.1:3100`** in your browser and confirm the top header badge shows **Flask API Connected**.

---

## 12-Step Live Presentation Workflow

### Step 1: Initialize the Sandbox
- On **Overview**, click **Initialize Sandbox** and click **Confirm Reset Sandbox** in the modal.
- **Expected Result:** CanaryGuard creates **100 sample files** across 10 extensions (`.txt`, `.csv`, `.json`, `.md`, `.log`, `.py`, `.html`, `.xml`, `.ini`, `.yaml`) plus **5 canary decoy files** (`105` total monitored files), clearing previous test incidents.

### Step 2: Confirm Real-Time Monitoring Is Active
- Check the **Monitoring Status** KPI card (if inactive, click **Start Monitoring**).
- **Viva Talking Point:** Explain that Python `watchdog` uses Linux kernel `inotify` (`Observer`) on native Linux `ext4` filesystems, and automatically falls back to `PollingObserver` when `/proc/mounts` detects a Windows-mounted WSL2 `9p` filesystem.

### Step 3: Create a Clean Backup Snapshot
- Click **Create Backup**.
- **Expected Result:** All `105` files are copied to `data/backups/snapshot/` (outside the monitored directory) and their original 256-bit **SHA-256** digests are recorded in `data/backups/manifest.json`.

### Step 4: Perform a Normal Single-File Edit
- Click **Test Normal Edit**.
- **Expected Result:** `simulator/normal_activity.py` appends a line of study notes to `sample_001.txt`. An event appears in **FILE SYSTEM EVENT LOG** marked `NORMAL`, while **Security Incidents** remains **`0`**.

### Step 5: Explain Why Normal Activity Does Not Trigger an Alert
- Switch to **Threat Activity** and point out the `NORMAL EDIT` badge:
  - Only **1 file** changed (well below the 8-file / 3-second burst threshold).
  - The file is **not** a canary decoy.
  - Its Shannon entropy (~`4.3 bits/byte`) matches ordinary readable text—and even if a single compressed `.zip` file with high entropy were saved, CanaryGuard treats entropy only as a supporting factor, never triggering containment on entropy alone.

### Step 6: Launch the Safe Attack Simulator
- Return to **Overview** and click **Simulate Attack**.
- **What Happens:** CanaryGuard launches `simulator/mock_attack.py` as a tracked child subprocess (`subprocess.Popen`), recording its `PID` and OS creation timestamp (`create_time`).

### Step 7: Demonstrate Canary & Burst Detection
- Within moments, the **SECURITY STATUS** banner turns red (**Threat Contained — Tracked Simulator Suspended (SIGSTOP)**) and displays the **6-Point Detection Summary**.
- Switch to **Canary Protection** and **Threat Activity** to show the recorded SQLite incident reasons (canary decoy modification, rapid burst count/rate, and elevated Shannon entropy).
- *(Note: Exact detection latency and the number of files modified before suspension vary depending on CPU load and whether the sandbox resides on native Linux `ext4` vs. WSL2 `9p`.)*

### Step 8: Inspect the Tracked Process State
- Open **Process Control**.
- Point out:
  - **Tracked Process PID** and script (`mock_attack.py`).
  - **Current Containment State:** `Suspended` (`Paused (SIGSTOP)`).
  - **Linux `/proc/<pid>/status`:** `T (stopped)` — read directly from the Linux `/proc` virtual filesystem.

### Step 9: Explain `SIGSTOP` and `SIGCONT`
- **Viva Talking Point:** Why suspend with `SIGSTOP` first instead of immediately killing with `SIGKILL`?
  - `SIGSTOP` cannot be caught or ignored by user-space code; the Linux scheduler immediately freezes the task while preserving its memory (`VmRSS`) and open file descriptors for inspection.
  - If a suspended tracked task turned out to be benign, an operator can click **Resume Process (SIGCONT)** to continue execution cleanly.

### Step 10: Confirm `SIGKILL` Termination
- In **Process Control**, click **Terminate Process (SIGKILL)** and confirm inside the modal dialog.
- **Expected Result:** CanaryGuard sends `SIGKILL` to the verified tracked PID and calls `wait()` (`waitpid`) so the exited child is reaped cleanly without leaving a zombie (`Z`) entry in the Linux process table.

### Step 11: Restore the Backup
- Open **Backup & Recovery**, click **Restore Backup**, and click **Confirm & Verify SHA-256** in the modal.
- **What Happens:** CanaryGuard pauses the file-monitor observer around restoration (avoiding self-triggered burst alerts), removes any stray files, and copies all backed-up files back into `data/protected/`.

### Step 12: Demonstrate SHA-256 Verification
- Inspect the **LAST RESTORE VERIFICATION** card on **Backup & Recovery**:
  - **Status:** `Recovery completed — 100% SHA-256 Verified`
  - **Files Expected / Restored / SHA-256 Verified:** `105 / 105 / 105` (`0` failed or mismatched).
- Switch back to **Canary Protection** to confirm all 5 decoy files are `INTACT` again, and check **Threat Activity** to see SQLite incident rows updated to `Restored & Verified`.

---

## Key Viva Questions & Concise Answers

1. **Why can external processes show `UNKNOWN PID`?**  
   Standard Linux `inotify` events report *which path* changed, not *which PID* wrote to it. When an external short-lived process runs `open() -> write() -> close()`, the file descriptor is already closed before user-space `/proc/<pid>/fd` scanning completes (a TOCTOU race). CanaryGuard logs an alert instead of guessing and freezing a wrong system process.
2. **How do you prevent PID-reuse mistakes when sending `SIGSTOP` or `SIGKILL`?**  
   `ProcessManager` records both `popen.pid` and `psutil.Process(pid).create_time()` at launch and verifies both match before sending any POSIX signal.
3. **Why use a `queue.Queue` between `FileMonitor` and `EventProcessor`?**  
   Producer-Consumer decoupling keeps the Watchdog callback thread non-blocking so disk reads (entropy) and SQLite writes never stall kernel event consumption during rapid modification bursts.
