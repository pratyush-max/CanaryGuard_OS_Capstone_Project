#!/usr/bin/env bash
# CanaryGuard Linux OS & /proc Diagnostic Script
# Demonstrates real Linux kernel telemetry used alongside CanaryGuard.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== 1. KERNEL & SYSTEM ENVIRONMENT ==="
uname -a
echo ""

echo "=== 2. LINUX /proc/meminfo & /proc/loadavg ==="
grep -E "^(MemTotal|MemFree|MemAvailable|SwapTotal|SwapFree):" /proc/meminfo || true
echo "Load Average (/proc/loadavg): $(cat /proc/loadavg)"
echo ""

echo "=== 3. FILESYSTEM MOUNT INSPECTION (/proc/mounts) ==="
df -Th "${REPO_ROOT}"
echo ""

echo "=== 4. ACTIVE CANARYGUARD PROCESSES (/proc/<pid>/status & fd count) ==="
FOUND_PROC=0
for pid_dir in /proc/[0-9]*; do
  pid="${pid_dir##*/}"
  if [[ -r "${pid_dir}/cmdline" ]]; then
    cmd="$(tr '\0' ' ' < "${pid_dir}/cmdline" 2>/dev/null || true)"
    if [[ "${cmd}" == *"CanaryGuard"* && ( "${cmd}" == *"app.py"* || "${cmd}" == *"mock_attack.py"* ) ]]; then
      FOUND_PROC=1
      echo "--- PID ${pid} ---"
      echo "Cmdline : ${cmd}"
      grep -E "^(Name|State|Pid|PPid|Threads|VmSize|VmRSS):" "${pid_dir}/status" 2>/dev/null || true
      fd_count="$(ls -1 "${pid_dir}/fd" 2>/dev/null | wc -l || echo "N/A")"
      echo "Open FDs: ${fd_count}"
    fi
  fi
done
if [[ "${FOUND_PROC}" -eq 0 ]]; then
  echo "No active CanaryGuard app.py or mock_attack.py processes currently running."
fi
echo ""

echo "=== 5. SAMPLE DATA SHA-256 INTEGRITY CHECK ==="
if [[ -d "${REPO_ROOT}/sample-data" ]]; then
  (cd "${REPO_ROOT}/sample-data" && sha256sum sample_* 00_CANARY_admin_credentials_decoy.txt)
fi
