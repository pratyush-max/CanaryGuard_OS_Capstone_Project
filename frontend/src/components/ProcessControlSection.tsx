"use client";

import React from "react";
import { Cpu, Loader2, OctagonX, Play, ShieldAlert, Zap } from "lucide-react";
import { HudPanel } from "./ui/HudPanel";
import { InfoTooltip } from "./ui/InfoTooltip";
import type { BackendDashboardState } from "@/types/canaryguard";

interface ProcessControlSectionProps {
  state: BackendDashboardState | null;
  backendConnected: boolean;
  busyAction: string | null;
  onResumeProcess: () => void;
  onRequestTerminateProcess: () => void;
  onSimulateAttack: () => void;
}

export const ProcessControlSection: React.FC<ProcessControlSectionProps> = ({
  state,
  backendConnected,
  busyAction,
  onResumeProcess,
  onRequestTerminateProcess,
  onSimulateAttack,
}) => {
  const proc = state?.process;
  const metrics = state?.metrics;

  const isAlive = Boolean(proc?.is_alive && proc?.pid !== null);
  const statusLower = (proc?.status_label || "").toLowerCase();
  const isSuspended = isAlive && statusLower.includes("paused");
  const isRunning = isAlive && !isSuspended;
  const isTerminated = !isAlive && proc?.pid !== null;

  let displayState: "Running" | "Suspended" | "Terminated" | "No Active Process" =
    "No Active Process";
  let stateTone: "emerald" | "gold" | "crimson" | "grey" = "grey";

  if (isRunning) {
    displayState = "Running";
    stateTone = "crimson";
  } else if (isSuspended) {
    displayState = "Suspended";
    stateTone = "gold";
  } else if (isTerminated) {
    displayState = "Terminated";
    stateTone = "grey";
  }

  // Recent incidents that had unknown external attribution
  const unknownAttributionIncidents = (state?.incidents ?? []).filter(
    (inc) => inc.process_pid === null
  );

  return (
    <div className="space-y-6">
      {/* Safety & Attribution Policy Banner */}
      <div className="cg-card border-canaryGold/35 bg-[#0A1017] p-4 flex items-start gap-3">
        <ShieldAlert className="h-5 w-5 text-canaryGold shrink-0 mt-0.5" />
        <div className="text-xs sm:text-sm text-[#C8D9E2] leading-relaxed">
          <strong className="text-canaryGold">Safe Containment Policy:</strong>{" "}
          CanaryGuard automatically sends <code>SIGSTOP</code>{" "}
          <strong>only</strong> to verified mock simulator subprocesses launched and tracked by CanaryGuard itself (checked via PID and OS creation timestamp). External or unidentified system processes are <strong>never</strong> automatically suspended or terminated.
        </div>
      </div>

      {/* Tracked Process Status & Controls */}
      <HudPanel
        title="TRACKED PROCESS CONTROL"
        subtitle="Real Linux /proc inspection and POSIX signal containment for the tracked simulator subprocess"
        badgeText={displayState.toUpperCase()}
        badgeTone={stateTone}
        variant={
          stateTone === "crimson"
            ? "crimson"
            : stateTone === "gold"
            ? "gold"
            : "default"
        }
        headerRight={
          <div className="flex flex-wrap items-center gap-2">
            {!isAlive && (
              <button
                type="button"
                disabled={!backendConnected || busyAction !== null}
                onClick={onSimulateAttack}
                className="inline-flex items-center gap-1.5 rounded-md border border-alertCrimson/60 bg-alertCrimson/15 px-3 py-1.5 text-xs font-semibold text-alertCrimson hover:bg-alertCrimson/25 disabled:opacity-45"
              >
                {busyAction === "attack" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Zap className="h-3.5 w-3.5" />
                )}
                <span>
                  {busyAction === "attack" ? "Launching..." : "Launch Safe Attack Simulator"}
                </span>
              </button>
            )}

            {isSuspended && (
              <button
                type="button"
                disabled={!backendConnected || busyAction !== null}
                onClick={onResumeProcess}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyberCyan/55 bg-cyberCyan/15 px-3 py-1.5 text-xs font-semibold text-cyberCyan hover:bg-cyberCyan/25 disabled:opacity-45"
              >
                {busyAction === "resume" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                <span>
                  {busyAction === "resume" ? "Resuming..." : "Resume Process (SIGCONT)"}
                </span>
              </button>
            )}

            {isAlive && (
              <button
                type="button"
                disabled={!backendConnected || busyAction !== null}
                onClick={onRequestTerminateProcess}
                className="inline-flex items-center gap-1.5 rounded-md border border-alertCrimson bg-alertCrimson/20 px-3 py-1.5 text-xs font-bold text-alertCrimson hover:bg-alertCrimson/35 disabled:opacity-45"
              >
                {busyAction === "kill" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <OctagonX className="h-3.5 w-3.5" />
                )}
                <span>
                  {busyAction === "kill" ? "Terminating..." : "Terminate Process (SIGKILL)"}
                </span>
              </button>
            )}
          </div>
        }
      >
        {!proc || proc.pid === null ? (
          <div className="flex flex-col items-center justify-center py-10 text-center text-sm text-[#8A9EA8]">
            <Cpu className="h-9 w-9 text-[#5B707B] mb-2.5" />
            <p className="font-medium text-[#C8D9E2]">
              No tracked test process is currently active.
            </p>
            <p className="text-xs mt-1 max-w-md">
              When you click <strong>Simulate Attack</strong>, CanaryGuard spawns{" "}
              <code>simulator/mock_attack.py</code>, tracks its Linux PID, and automatically suspends it with{" "}
              <code>SIGSTOP</code> once anomalous file activity is detected.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8]">Tracked Process PID</div>
                <div className="mt-1 font-mono text-xl font-bold text-cyberCyan">
                  PID {proc.pid}
                </div>
                <div className="mt-0.5 text-xs text-[#94A8B3]">
                  {proc.process_name || "python"} ({proc.script || "mock_attack.py"})
                </div>
              </div>

              <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8] flex items-center">
                  <span>Current Containment State</span>
                  <InfoTooltip
                    term="SIGSTOP vs SIGCONT vs SIGKILL"
                    explanation="SIGSTOP suspends a tracked process in memory without killing it; SIGCONT resumes it; SIGKILL permanently terminates it after confirmation."
                  />
                </div>
                <div
                  className={`mt-1 font-display text-lg font-bold ${
                    isRunning
                      ? "text-alertCrimson"
                      : isSuspended
                      ? "text-canaryGold"
                      : "text-[#94A8B3]"
                  }`}
                >
                  {displayState}
                </div>
                <div className="mt-0.5 text-xs text-[#94A8B3]">{proc.status_label}</div>
              </div>

              <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8] flex items-center">
                  <span>
                    Linux <code>/proc/&lt;pid&gt;/status</code>
                  </span>
                  <InfoTooltip
                    term="RSS vs VMS & Nice Priority"
                    explanation="RSS (Resident Set Size) is actual physical RAM used; VMS (Virtual Memory Size) is total mapped virtual address space. Nice priority (-20 to +19) controls OS CPU scheduling."
                  />
                </div>
                <div className="mt-1 font-mono text-base font-bold text-[#E6F1F5]">
                  {proc.proc_details?.kernel_state || proc.os_status || "—"}
                </div>
                <div className="mt-0.5 text-xs text-[#94A8B3]">
                  RSS: {proc.memory_rss_mb ? `${proc.memory_rss_mb} MB` : "0.0 MB"} | VMS:{" "}
                  {proc.memory_vms_mb ? `${proc.memory_vms_mb} MB` : "0.0 MB"}
                </div>
                <div className="mt-0.5 text-xs text-[#94A8B3]">
                  CPU: {proc.cpu_percent !== undefined ? `${proc.cpu_percent}%` : "0.0%"} | Nice:{" "}
                  {proc.nice_priority !== null && proc.nice_priority !== undefined
                    ? proc.nice_priority
                    : "—"}
                </div>
              </div>

              <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8]">Containment Response</div>
                <div className="mt-1 font-mono text-base font-bold text-cyberGreen">
                  {proc.containment_latency_ms !== null &&
                  proc.containment_latency_ms !== undefined
                    ? `${proc.containment_latency_ms} ms`
                    : "—"}
                </div>
                <div className="mt-0.5 text-xs text-[#94A8B3]">
                  Files modified before freeze:{" "}
                  {metrics?.files_modified_before_containment ?? "—"}
                </div>
              </div>
            </div>

            {proc.cmdline && (
              <div className="rounded border border-white/10 bg-[#060A0F] p-3 font-mono text-xs text-[#A5B8C2] break-all">
                <span className="text-[#6F8490] mr-2">CMDLINE:</span>
                {proc.cmdline}
              </div>
            )}
          </div>
        )}
      </HudPanel>

      {/* System Memory (RSS/VMS), CPU & Concurrency Resource Safety Panel */}
      {state?.resources && (
        <HudPanel
          title="SYSTEM MEMORY, STORAGE & RESOURCE SAFETY"
          subtitle="Live host RAM/CPU metrics from psutil & /proc/meminfo, daemon RSS/VMS, and concurrency safety"
          badgeText={`DAEMON PID ${state.resources.daemon_process.pid}`}
          badgeTone="cyan"
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
              <div className="text-xs text-[#8A9EA8]">System Physical RAM</div>
              <div className="mt-1 font-mono text-lg font-bold text-cyberCyan">
                {state.resources.system_memory.percent_used}% Used
              </div>
              <div className="mt-0.5 text-xs text-[#94A8B3]">
                {state.resources.system_memory.used_mb} / {state.resources.system_memory.total_mb} MB
                {" "}(Avail: {state.resources.system_memory.available_mb} MB)
              </div>
            </div>

            <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
              <div className="text-xs text-[#8A9EA8] flex items-center">
                <span>Monitor Daemon Memory</span>
                <InfoTooltip
                  term="RSS vs VMS"
                  explanation="RSS (Resident Set Size) is the physical RAM currently occupied by the Python monitoring daemon. VMS (Virtual Memory Size) is its full mapped virtual address space."
                />
              </div>
              <div className="mt-1 font-mono text-lg font-bold text-cyberGreen">
                RSS {state.resources.daemon_process.rss_mb} MB
              </div>
              <div className="mt-0.5 text-xs text-[#94A8B3]">
                VMS: {state.resources.daemon_process.vms_mb} MB • Threads:{" "}
                {state.resources.daemon_process.threads}
              </div>
            </div>

            <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
              <div className="text-xs text-[#8A9EA8]">Host CPU &amp; Storage</div>
              <div className="mt-1 font-mono text-lg font-bold text-[#E6F1F5]">
                CPU {state.resources.system_cpu.cpu_percent}% ({state.resources.system_cpu.cpu_count} cores)
              </div>
              <div className="mt-0.5 text-xs text-[#94A8B3]">
                Disk Free: {state.resources.storage.disk_free_gb} GB (
                {state.resources.storage.filesystem_type})
              </div>
            </div>

            <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5">
              <div className="text-xs text-[#8A9EA8] flex items-center">
                <span>Deadlock &amp; Sync Safety</span>
                <InfoTooltip
                  term="Deadlock Prevention"
                  explanation="CanaryGuard uses non-nested per-module locks and a bounded producer-consumer queue so watcher and consumer threads cannot form a circular wait."
                />
              </div>
              <div className="mt-1 text-xs font-semibold text-canaryGold">
                Bounded Queue + Non-Nested Locks
              </div>
              <div className="mt-0.5 text-[11px] text-[#94A8B3] leading-snug">
                {state.resources.sync_safety}
              </div>
            </div>
          </div>
        </HudPanel>
      )}

      {/* Unknown External Process Attribution Log (if any unattributed external alerts occurred) */}
      <HudPanel
        title="EXTERNAL / UNATTRIBUTED PROCESS OBSERVATIONS"
        subtitle="Alerts where file changes occurred outside CanaryGuard's tracked subprocess"
        badgeText={`${unknownAttributionIncidents.length} UNATTRIBUTED`}
        badgeTone="grey"
      >
        {unknownAttributionIncidents.length === 0 ? (
          <p className="text-sm text-[#8A9EA8]">
            No unattributed external process alerts recorded. All detected test incidents were matched to confirmed tracked PIDs.
          </p>
        ) : (
          <div className="space-y-2 text-xs">
            {unknownAttributionIncidents.slice(0, 5).map((inc) => (
              <div
                key={inc.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-white/10 bg-[#070C12] p-3"
              >
                <div>
                  <span className="font-mono font-bold text-[#D0E0E8]">
                    Incident #{inc.id} ({inc.timestamp})
                  </span>{" "}
                  — <span className="font-mono text-canaryGold">{inc.file_path}</span>
                </div>
                <span className="rounded border border-[#4B5C66] bg-[#121A22] px-2 py-0.5 font-mono text-[#B8CAD4]">
                  UNKNOWN PID — Not Auto-Suspended ({inc.containment_status})
                </span>
              </div>
            ))}
          </div>
        )}
      </HudPanel>
    </div>
  );
};
