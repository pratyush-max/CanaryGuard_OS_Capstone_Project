# Security Policy

## Project Scope & Academic Prototype Notice

**CanaryGuard** is an educational, user-space Linux security prototype developed as a university Operating Systems capstone project.

It is designed for controlled demonstrations inside its dedicated sandbox directory (`data/protected/`). **It is not an enterprise Endpoint Detection and Response (EDR) agent, antivirus engine, kernel security module, or production backup solution**, and should not be deployed to protect sensitive production systems.

---

## Reporting a Security Vulnerability

If you discover a security bug—such as a sandbox path-traversal bypass, command/SQL injection flaw, unsafe signal target handling, or accidental network exposure—please report it responsibly:

1. **Preferred:** Use GitHub's private vulnerability reporting feature on this repository's **Security** tab:  
   `https://github.com/pratyush-max/CanaryGuard_OS_Capstone_Project/security/advisories`
2. If private advisories are not enabled, open an issue describing the affected module and general nature of the problem without posting destructive exploit payloads.

Please do not test vulnerabilities against systems you do not own.

---

## Built-In Safety Principles

CanaryGuard enforces strict safety boundaries across both code and UI:

1. **Sandbox-Only Mock Simulator (`simulator/mock_attack.py`):**
   - Refuses to run unless the target folder contains a valid `.canaryguard_sandbox` marker file matching CanaryGuard's expected signature.
   - Resolves every path with `Path.resolve()` and `is_relative_to()` to block `../` traversal or symlink escapes.
   - Implements **no real encryption**, **no network activity**, and **no credential/home-directory access**.
2. **Tracked-Process-Only Containment (`core/process_manager.py`):**
   - Automatic `SIGSTOP` suspension applies **exclusively** to child simulator subprocesses launched and tracked by CanaryGuard itself, verified by both `PID` and OS process creation timestamp (`create_time`).
   - External processes whose PIDs cannot be reliably confirmed are **never** suspended or killed; CanaryGuard logs an alert instead.
   - `SIGKILL` termination requires explicit user confirmation (`confirmed=True`) in both the UI and backend API.
3. **Localhost Binding:**
   - Both the Flask backend (`127.0.0.1:5000`) and Next.js frontend (`127.0.0.1:3100`) bind strictly to `127.0.0.1` by default rather than `0.0.0.0`.
4. **Isolated Backup Storage:**
   - Snapshot backups and SHA-256 manifests are stored separately in `data/backups/`, and restoration refuses any destination outside `data/protected/`.

---

## Known Security & Architectural Limitations

- **Linux `inotify` Writer Attribution:** `inotify` events report modified paths without providing the writer's PID. Short-lived external writes typically close their file descriptors before user-space `/proc/<pid>/fd` inspection runs, resulting in `UNKNOWN PID`.
- **User-Space Privileges:** Because CanaryGuard runs in user space without root privileges (`sudo` is not required), a process running under the same or higher privilege level outside the simulator could tamper with local user-writable directories.
- **Shannon Entropy Heuristic:** High byte entropy occurs in legitimate compressed files (`.zip`, `.png`, `.pdf`) as well as random/encrypted data; CanaryGuard uses entropy strictly as a corroborating signal alongside burst and canary activity.
