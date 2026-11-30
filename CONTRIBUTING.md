# Contributing to CanaryGuard

Thank you for your interest in contributing to **CanaryGuard**. This project is an Operating Systems capstone prototype focused on user-space Linux file-system monitoring, decoy tripwires, safe process containment, and verified backup recovery.

---

## Local Development Setup

CanaryGuard requires a Linux environment (native Ubuntu Linux or WSL2 Ubuntu on Windows) for `/proc` inspection and POSIX signal handling (`SIGSTOP`, `SIGCONT`, `SIGKILL`).

### 1. Backend (Python + Flask)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

The Flask API starts on `http://127.0.0.1:5000`.

### 2. Frontend (Next.js + TypeScript)

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:3100`. Requests to `/api/*` are proxied automatically to `http://127.0.0.1:5000/api/*`.

---

## Running Tests and Checks

Before opening a pull request, verify both stacks locally:

```bash
# 1. Backend unit & integration tests (from repository root)
python -m unittest discover -s tests -p "test_*.py" -v

# 2. Frontend TypeScript & production build checks
cd frontend
npx tsc --noEmit
npm run build
```

---

## Branch and Commit Conventions

- Create focused feature or fix branches from `main` (for example: `feat/alert-filtering`, `fix/restore-path-check`, `docs/architecture-diagram`).
- Use clear, imperative commit messages following Conventional Commits style:
  - `feat:` new user-facing or backend capability
  - `fix:` bug fix
  - `docs:` documentation updates
  - `test:` test additions or improvements
  - `chore:` build, CI, or tooling maintenance

---

## Coding and Safety Expectations

1. **Preserve Sandbox Confinement:** All file generation, simulated attacks, and restorations must remain strictly inside `data/protected/` and `data/backups/`, validated via `ensure_within_directory()`.
2. **Safe Process Containment:** Automatic `SIGSTOP` containment must target only verified child processes spawned and tracked by CanaryGuard. Never automatically suspend or terminate external or uncertain system PIDs.
3. **Parameterized SQL:** Always use `?` parameter placeholders in `database/db_manager.py`.
4. **Honest Technical Claims:** Do not describe CanaryGuard as a kernel module, syscall tracer, or guaranteed ransomware prevention tool.
5. **Repository Hygiene:** Never commit `.venv/`, `node_modules/`, `.next/`, SQLite `.db` files, generated sandbox/backup files, secrets, or machine-specific local paths.
