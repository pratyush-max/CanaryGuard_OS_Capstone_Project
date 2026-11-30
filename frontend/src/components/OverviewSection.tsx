"use client";

import React from "react";
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Database,
  FileEdit,
  FolderSync,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Square,
  Zap,
} from "lucide-react";
import { HudPanel } from "./ui/HudPanel";
import { InfoTooltip } from "./ui/InfoTooltip";
import type { BackendDashboardState, NavSectionId } from "@/types/canaryguard";

interface OverviewSectionProps {
  state: BackendDashboardState | null;
  backendConnected: boolean;
  busyAction: string | null;
  onRequestInitializeSandbox: () => void;
  onStartMonitoring: () => void;
  onStopMonitoring: () => void;
  onCreateBackup: () => void;
  onNormalEdit: () => void;
  onSimulateAttack: () => void;
  onNavigate: (section: NavSectionId) => void;
  onOpenRestoreModal: () => void;
}

const SAMPLE_EXTENSION_GROUPS = [
  ".txt",
  ".csv",
  ".json",
  ".md",
  ".log",
  ".py",
  ".html",
  ".xml",
  ".ini",
  ".yaml",
];

export const OverviewSection: React.FC<OverviewSectionProps> = ({
  state,
  backendConnected,
  busyAction,
  onRequestInitializeSandbox,
  onStartMonitoring,
  onStopMonitoring,
  onCreateBackup,
  onNormalEdit,
  onSimulateAttack,
  onNavigate,
  onOpenRestoreModal,
}) => {
  const monitoringActive = state?.monitoring_active ?? false;
  const sampleFiles = state?.protected_folder.sample_files ?? 0;
  const totalMonitored = state?.protected_folder.total_monitored_files ?? 0;
  const canariesTotal = state?.canaries.total_canaries ?? 0;
  const canariesIntact = state?.canaries.intact_canaries ?? 0;
  const canariesCompromised = state?.canaries.compromised_canaries ?? 0;
  const incidents = state?.incidents ?? [];
  const totalIncidents = state?.incidents_total ?? 0;
  const unrecoveredIncident = incidents.find(
    (inc) => !inc.recovery_status.toLowerCase().includes("restored")
  );
  const recentEvents = state?.recent_events ?? [];
  const lastRec = state?.backup.last_recovery ?? null;

  // Determine clear Security Status posture (Green / Gold / Red / Grey)
  let postureTone: "emerald" | "gold" | "crimson" | "grey" = "grey";
  let postureHeadline = "Monitoring Inactive";
  let postureDescription =
    "File-system monitoring is currently paused. Start monitoring to watch the dedicated sandbox directory for suspicious file modifications.";

  if (!backendConnected || !state) {
    postureTone = "grey";
    postureHeadline = "Backend Service Unavailable";
    postureDescription =
      "Cannot reach the local Flask API at 127.0.0.1:5000. Start python app.py in a Linux / WSL2 Ubuntu terminal to enable live monitoring, process containment, and backup actions.";
  } else if (unrecoveredIncident) {
    postureTone = "crimson";
    postureHeadline = state.process.status_label.toLowerCase().includes("paused")
      ? "Threat Contained — Tracked Simulator Suspended (SIGSTOP)"
      : "Security Incident Detected — Recovery Recommended";
    postureDescription =
      "Suspicious file activity was recorded inside the sandbox folder. Review the incident breakdown below, terminate any active test simulator in Process Control, and restore clean files from your SHA-256 backup.";
  } else if (canariesCompromised > 0) {
    postureTone = "gold";
    postureHeadline = "Warning — Canary Decoy File Modified or Missing";
    postureDescription = `${canariesCompromised} canary decoy file(s) no longer match their recorded SHA-256 hash. Restore from a verified backup or reinitialize the sandbox.`;
  } else if (monitoringActive) {
    postureTone = "emerald";
    postureHeadline = "Monitoring Active — Normal File Activity";
    postureDescription = `Watching ${totalMonitored} files (${sampleFiles} sample files and ${canariesTotal} canary decoys) via Python Watchdog (${
      state.observer_backend || "inotify"
    }). Protected path: ${state.protected_folder.path}`;
  }

  const isDisabled = !backendConnected || busyAction !== null;

  return (
    <div className="space-y-6">
      {/* 1 & 2. Security Status Header + Full-Width Readable Description */}
      <HudPanel
        title="SECURITY STATUS"
        subtitle="User-space Linux file-system monitoring and tracked process containment status"
        badgeText={
          !backendConnected
            ? "DISCONNECTED"
            : postureTone === "crimson"
            ? "INCIDENT ACTIVE"
            : postureTone === "gold"
            ? "WARNING"
            : monitoringActive
            ? "MONITORING ACTIVE"
            : "MONITORING INACTIVE"
        }
        badgeTone={postureTone}
        variant={postureTone === "grey" ? "default" : postureTone}
      >
        <div className="flex items-start gap-4">
          <div
            className={`mt-0.5 flex h-12 w-12 shrink-0 items-center justify-center rounded-lg border ${
              postureTone === "crimson"
                ? "border-alertCrimson/60 bg-alertCrimson/15 text-alertCrimson"
                : postureTone === "gold"
                ? "border-canaryGold/60 bg-canaryGold/15 text-canaryGold"
                : postureTone === "emerald"
                ? "border-cyberGreen/50 bg-cyberGreen/12 text-cyberGreen"
                : "border-[#4B5C66] bg-[#121A22] text-[#94A8B3]"
            }`}
          >
            {postureTone === "crimson" ? (
              <AlertOctagon className="h-6 w-6" />
            ) : postureTone === "gold" ? (
              <ShieldAlert className="h-6 w-6" />
            ) : postureTone === "emerald" ? (
              <ShieldCheck className="h-6 w-6" />
            ) : (
              <Activity className="h-6 w-6" />
            )}
          </div>

          <div className="min-w-0 flex-1">
            <h3 className="text-lg sm:text-xl font-bold text-[#E6F1F5]">
              {postureHeadline}
            </h3>
            <p className="text-sm text-[#B8CAD4] mt-1.5 leading-relaxed break-words">
              {postureDescription}
            </p>
          </div>
        </div>

        {/* 6-Point Structured Incident Explanation Box */}
        {unrecoveredIncident && (
          <div className="mt-5 rounded-lg border border-alertCrimson/50 bg-[#14090E]/90 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-alertCrimson/30 pb-2.5 mb-3">
              <span className="font-mono text-xs font-bold uppercase tracking-wider text-alertCrimson">
                Detection Summary — Incident #{unrecoveredIncident.id} ({unrecoveredIncident.timestamp})
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => onNavigate("PROCESS_CONTROL")}
                  className="rounded border border-canaryGold/50 bg-[#0B1118] px-3 py-1 text-xs font-semibold text-canaryGold hover:bg-canaryGold/15"
                >
                  Open Process Control
                </button>
                <button
                  type="button"
                  disabled={isDisabled || !state?.backup.has_backup}
                  onClick={onOpenRestoreModal}
                  className="rounded border border-cyberGreen/55 bg-cyberGreen/15 px-3 py-1 text-xs font-semibold text-cyberGreen hover:bg-cyberGreen/25 disabled:opacity-45"
                >
                  Restore Backup Files
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-sm">
              <div className="rounded bg-[#090D12] p-3 border border-white/10">
                <div className="text-xs font-semibold text-[#8A9EA8]">1. What happened?</div>
                <div className="mt-1 font-medium text-[#E6F1F5]">
                  Suspicious <code className="text-cyberCyan">{unrecoveredIncident.event_type}</code> activity detected ({unrecoveredIncident.severity}).
                </div>
              </div>

              <div className="rounded bg-[#090D12] p-3 border border-white/10">
                <div className="text-xs font-semibold text-[#8A9EA8]">2. Which file was affected?</div>
                <div className="mt-1 font-mono text-xs text-canaryGold break-all">
                  {unrecoveredIncident.file_path}
                </div>
              </div>

              <div className="rounded bg-[#090D12] p-3 border border-white/10">
                <div className="text-xs font-semibold text-[#8A9EA8]">3. Why was it suspicious?</div>
                <div className="mt-1 text-xs text-[#E6F1F5] leading-relaxed">
                  {unrecoveredIncident.detection_reason}
                </div>
              </div>

              <div className="rounded bg-[#090D12] p-3 border border-white/10">
                <div className="text-xs font-semibold text-[#8A9EA8]">4. Was the writer PID identified?</div>
                <div className="mt-1 text-xs text-[#E6F1F5]">
                  {unrecoveredIncident.process_pid !== null ? (
                    <>
                      Yes — <strong className="font-mono text-cyberCyan">PID {unrecoveredIncident.process_pid}</strong> (
                      {unrecoveredIncident.process_name || "python"}) [{unrecoveredIncident.attribution_type}]
                    </>
                  ) : (
                    <>
                      Unknown PID — Linux <code>inotify</code> does not report writer PIDs for external short-lived file writes.
                    </>
                  )}
                </div>
              </div>

              <div className="rounded bg-[#090D12] p-3 border border-white/10">
                <div className="text-xs font-semibold text-[#8A9EA8]">5. Was any process actually suspended?</div>
                <div className="mt-1 text-xs font-semibold text-canaryGold">
                  {unrecoveredIncident.containment_status}
                </div>
              </div>

              <div className="rounded bg-[#090D12] p-3 border border-white/10">
                <div className="text-xs font-semibold text-[#8A9EA8]">6. What recovery action is available?</div>
                <div className="mt-1 text-xs text-[#E6F1F5]">
                  {state?.backup.has_backup
                    ? "Terminate any active simulator in Process Control, then restore verified files from your SHA-256 backup."
                    : "No backup snapshot exists yet. Use Initialize Sandbox to reset the test files."}
                </div>
              </div>
            </div>
          </div>
        )}
      </HudPanel>

      {/* 3. Five Readable KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="cg-card p-4 min-w-0">
          <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8]">
            Monitoring Status
          </div>
          <div
            className={`mt-2 font-display text-2xl font-bold ${
              monitoringActive ? "text-cyberGreen" : "text-[#94A8B3]"
            }`}
          >
            {monitoringActive ? "Active" : "Inactive"}
          </div>
          <div className="mt-1.5 font-mono text-xs text-[#94A8B3] break-words">
            Observer: {state?.observer_backend || "—"}
          </div>
        </div>

        <div className="cg-card p-4 min-w-0">
          <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8]">
            Protected Files
          </div>
          <div className="mt-2 font-display text-2xl font-bold text-[#E6F1F5]">
            {sampleFiles}
          </div>
          <div className="mt-1.5 text-xs text-[#94A8B3]">
            {totalMonitored} total monitored (incl. {canariesTotal} decoys)
          </div>
        </div>

        <div className="cg-card p-4 min-w-0">
          <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8] flex items-center">
            <span>Canary Files</span>
            <InfoTooltip
              term="Canary File"
              explanation="A decoy file used to detect suspicious access or modification. Detection is evaluated alongside other file activity."
            />
          </div>
          <div
            className={`mt-2 font-display text-2xl font-bold ${
              canariesCompromised > 0 ? "text-alertCrimson" : "text-canaryGold"
            }`}
          >
            {canariesIntact} / {canariesTotal}
          </div>
          <div className="mt-1.5 text-xs text-[#94A8B3]">
            {canariesCompromised > 0
              ? `${canariesCompromised} decoy(s) modified or deleted`
              : "All decoy files intact"}
          </div>
        </div>

        <div className="cg-card p-4 min-w-0">
          <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8]">
            Security Incidents
          </div>
          <div
            className={`mt-2 font-display text-2xl font-bold ${
              totalIncidents > 0 ? "text-alertCrimson" : "text-cyberGreen"
            }`}
          >
            {totalIncidents}
          </div>
          <div className="mt-1.5 text-xs text-[#94A8B3]">
            {state?.metrics.detection_latency_ms !== null &&
            state?.metrics.detection_latency_ms !== undefined
              ? `Detection latency: ${state.metrics.detection_latency_ms} ms`
              : "Recorded in SQLite database"}
          </div>
        </div>

        <div className="cg-card p-4 min-w-0">
          <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8] flex items-center">
            <span>Backup Snapshot</span>
            <InfoTooltip
              term="SHA-256 Backup"
              explanation="Stores a separate snapshot of protected files with SHA-256 hashes. Backup creation is tracked separately from restore verification."
            />
          </div>
          <div
            className={`mt-2 font-display text-xl font-bold ${
              state?.backup.has_backup ? "text-cyberCyan" : "text-[#94A8B3]"
            }`}
          >
            {state?.backup.has_backup
              ? `${state.backup.total_backed_up} Files Backed Up`
              : "No Backup"}
          </div>
          <div className="mt-1.5 text-xs text-[#94A8B3] space-y-0.5 break-words">
            <div>
              Backed up:{" "}
              <span className="font-mono text-[#D0E0E8]">
                {state?.backup.backup_created_at || "None"}
              </span>
            </div>
            <div>
              Last restore:{" "}
              <span className="font-mono text-[#D0E0E8]">
                {lastRec
                  ? `${lastRec.verification_rate}% SHA-256 (${lastRec.restored_at})`
                  : "Not run yet"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Compact OS Memory (RSS/VMS) & Storage Resource Telemetry Strip */}
      {state?.resources && (
        <div className="cg-card px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-[#94A8B3]">
          <div className="flex flex-wrap items-center gap-4">
            <span>
              <strong className="text-[#D0E0E8]">Host RAM:</strong>{" "}
              <span className="font-mono text-cyberCyan">
                {state.resources.system_memory.percent_used}% ({state.resources.system_memory.used_mb} /{" "}
                {state.resources.system_memory.total_mb} MB)
              </span>
            </span>
            <span className="flex items-center">
              <strong className="text-[#D0E0E8] mr-1">Monitor Daemon:</strong>
              <span className="font-mono text-cyberGreen">
                RSS {state.resources.daemon_process.rss_mb} MB | VMS {state.resources.daemon_process.vms_mb} MB
              </span>
              <InfoTooltip
                term="RSS vs VMS"
                explanation="RSS is actual physical RAM used by the monitoring process; VMS is total virtual memory mapped."
              />
            </span>
            <span>
              <strong className="text-[#D0E0E8]">Host CPU:</strong>{" "}
              <span className="font-mono text-[#E6F1F5]">
                {state.resources.system_cpu.cpu_percent}% ({state.resources.system_cpu.cpu_count} cores)
              </span>
            </span>
          </div>
          <div className="font-mono text-xs text-[#8A9EA8]">
            Storage: {state.resources.storage.disk_free_gb} GB free ({state.resources.storage.filesystem_type})
          </div>
        </div>
      )}

      {/* 4. Separate, Clearly Spaced Primary Action Toolbar */}
      <section
        aria-label="Primary Sandbox Controls"
        className="cg-card px-4 py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
      >
        <div className="text-xs sm:text-sm font-semibold text-[#B8CAD4]">
          Sandbox Controls
          <span className="block sm:inline sm:ml-2 font-normal text-xs text-[#8A9EA8]">
            Operate strictly inside <code>data/protected/</code>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={isDisabled}
            onClick={onRequestInitializeSandbox}
            className="inline-flex items-center gap-2 rounded-md border border-cyberCyan/45 bg-[#0A131C] px-3.5 py-2 text-sm font-semibold text-cyberCyan hover:bg-cyberCyan/15 disabled:opacity-45 transition-colors"
          >
            {busyAction === "init" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <FolderSync className="h-4 w-4" />
            )}
            <span>{busyAction === "init" ? "Initializing..." : "Initialize Sandbox"}</span>
          </button>

          {monitoringActive ? (
            <button
              type="button"
              disabled={isDisabled}
              onClick={onStopMonitoring}
              className="inline-flex items-center gap-2 rounded-md border border-[#5A6D78] bg-[#101820] px-3.5 py-2 text-sm font-semibold text-[#D0E0E8] hover:border-white/40 disabled:opacity-45 transition-colors"
            >
              {busyAction === "monitor_stop" ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Square className="h-4 w-4" />
              )}
              <span>{busyAction === "monitor_stop" ? "Stopping..." : "Stop Monitoring"}</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={isDisabled}
              onClick={onStartMonitoring}
              className="inline-flex items-center gap-2 rounded-md border border-cyberGreen/60 bg-cyberGreen/15 px-3.5 py-2 text-sm font-semibold text-cyberGreen hover:bg-cyberGreen/25 disabled:opacity-45 transition-colors"
            >
              {busyAction === "monitor_start" ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Play className="h-4 w-4" />
              )}
              <span>{busyAction === "monitor_start" ? "Starting..." : "Start Monitoring"}</span>
            </button>
          )}

          <button
            type="button"
            disabled={isDisabled}
            onClick={onCreateBackup}
            className="inline-flex items-center gap-2 rounded-md border border-canaryGold/50 bg-[#0A131C] px-3.5 py-2 text-sm font-semibold text-canaryGold hover:bg-canaryGold/15 disabled:opacity-45 transition-colors"
          >
            {busyAction === "backup" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Database className="h-4 w-4" />
            )}
            <span>{busyAction === "backup" ? "Creating Backup..." : "Create Backup"}</span>
          </button>

          <button
            type="button"
            disabled={isDisabled}
            onClick={onNormalEdit}
            title="Append a harmless line to one sample .txt file to verify normal activity produces no alert"
            className="inline-flex items-center gap-2 rounded-md border border-cyberGreen/40 bg-[#0A131C] px-3.5 py-2 text-sm font-semibold text-cyberGreen hover:bg-cyberGreen/15 disabled:opacity-45 transition-colors"
          >
            {busyAction === "normal" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <FileEdit className="h-4 w-4" />
            )}
            <span>{busyAction === "normal" ? "Editing File..." : "Test Normal Edit"}</span>
          </button>

          <button
            type="button"
            disabled={isDisabled}
            onClick={onSimulateAttack}
            className="inline-flex items-center gap-2 rounded-md border border-alertCrimson/70 bg-alertCrimson/18 px-4 py-2 text-sm font-bold text-alertCrimson hover:bg-alertCrimson/30 disabled:opacity-45 transition-colors"
          >
            {busyAction === "attack" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Zap className="h-4 w-4" />
            )}
            <span>{busyAction === "attack" ? "Launching..." : "Simulate Attack"}</span>
          </button>
        </div>
      </section>

      {/* 5. Two-Column Overview Grid: Protected File Map + File System Event Log */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <HudPanel
          title="PROTECTED FILE MAP"
          subtitle="Canary decoys and sample file types inside data/protected"
          badgeText={`${totalMonitored} MONITORED`}
          badgeTone={canariesCompromised > 0 ? "crimson" : "emerald"}
          className="xl:col-span-5"
        >
          <div className="space-y-4">
            <div>
              <div className="flex items-center justify-between text-xs font-semibold text-[#94A8B3] mb-2">
                <span>CANARY DECOY FILES ({canariesIntact}/{canariesTotal} INTACT)</span>
                <button
                  type="button"
                  onClick={() => onNavigate("CANARY_PROTECTION")}
                  className="text-cyberCyan hover:underline"
                >
                  View Details &rarr;
                </button>
              </div>

              <div className="space-y-2">
                {(state?.canaries.files ?? []).length === 0 ? (
                  <div className="rounded border border-white/10 bg-[#070C12] p-3 text-xs text-[#8A9EA8]">
                    No canary files loaded yet. Click Initialize Sandbox above to generate sample and decoy files.
                  </div>
                ) : (
                  state?.canaries.files.map((c) => {
                    const intact = c.status === "INTACT";
                    return (
                      <div
                        key={c.id}
                        className={`flex items-start justify-between gap-3 rounded border px-3 py-2 text-xs ${
                          intact
                            ? "border-canaryGold/35 bg-canaryGold/8"
                            : "border-alertCrimson/60 bg-alertCrimson/15"
                        }`}
                      >
                        <span className="font-mono text-[#E6F1F5] break-all">
                          {c.rel_path}
                        </span>
                        <span
                          className={`shrink-0 rounded px-2 py-0.5 font-mono text-[11px] font-bold ${
                            intact
                              ? "bg-cyberGreen/15 text-cyberGreen"
                              : "bg-alertCrimson/25 text-alertCrimson"
                          }`}
                        >
                          {c.status}
                        </span>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            <div className="border-t border-white/10 pt-3">
              <div className="text-xs font-semibold text-[#94A8B3] mb-2">
                PROTECTED SAMPLE FILE TYPES ({sampleFiles} FILES)
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                {SAMPLE_EXTENSION_GROUPS.map((ext) => (
                  <div
                    key={ext}
                    className="rounded border border-cyberCyan/25 bg-[#070D14] px-2 py-2 text-center"
                  >
                    <div className="font-mono text-xs font-bold text-cyberCyan">{ext}</div>
                    <div className="text-[11px] text-[#8A9EA8] mt-0.5">
                      {sampleFiles >= 10 ? `~${Math.floor(sampleFiles / 10)}` : "—"} files
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </HudPanel>

        <HudPanel
          title="FILE SYSTEM EVENT LOG"
          subtitle="Recent Python Watchdog (inotify / polling) events in the protected folder"
          badgeText={`${recentEvents.length} RECENT`}
          badgeTone="cyan"
          className="xl:col-span-7"
          headerRight={
            <button
              type="button"
              onClick={() => onNavigate("THREAT_ACTIVITY")}
              className="text-xs font-semibold text-cyberCyan hover:underline"
            >
              Full Threat Activity &rarr;
            </button>
          }
        >
          {recentEvents.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center text-sm text-[#8A9EA8]">
              <CheckCircle2 className="h-8 w-8 text-cyberGreen/70 mb-2" />
              <p>No recent file modifications observed since last reset.</p>
              <p className="text-xs mt-1">
                Use <strong>Test Normal Edit</strong> or <strong>Simulate Attack</strong> in the toolbar above.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto hud-scroll max-h-[360px]">
              <table className="w-full text-left border-collapse text-sm">
                <thead className="sticky top-0 bg-[#080E15] text-xs uppercase text-[#8A9EA8] border-b border-white/10">
                  <tr>
                    <th className="py-2.5 px-3">Time</th>
                    <th className="py-2.5 px-3">Event</th>
                    <th className="py-2.5 px-3">Affected File</th>
                    <th className="py-2.5 px-3">
                      Entropy
                      <InfoTooltip
                        term="Shannon Entropy"
                        explanation="A measure of how unpredictable file contents are (0.0 to 8.0 bits/byte); a high value alone does not establish ransomware."
                      />
                    </th>
                    <th className="py-2.5 px-3">Assessment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10 text-[13px]">
                  {recentEvents.slice(0, 12).map((ev, i) => {
                    const isAlert = ev.severity === "CRITICAL" || ev.severity === "HIGH";
                    return (
                      <tr
                        key={`${ev.timestamp}-${ev.file_path}-${i}`}
                        className={isAlert ? "bg-alertCrimson/10" : "hover:bg-white/[0.02]"}
                      >
                        <td className="py-2.5 px-3 font-mono text-xs text-[#94A8B3] whitespace-nowrap">
                          {ev.timestamp}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-xs text-cyberCyan whitespace-nowrap">
                          {ev.event_type}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-xs text-[#E6F1F5] break-all">
                          {ev.file_path}
                          {ev.is_canary && (
                            <span className="ml-2 rounded bg-canaryGold/20 border border-canaryGold/50 px-1.5 py-0.2 text-[10px] font-bold text-canaryGold">
                              CANARY
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-xs whitespace-nowrap">
                          {ev.entropy !== null && ev.entropy !== undefined
                            ? `${ev.entropy.toFixed(2)} b/B`
                            : "—"}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`inline-block rounded px-2 py-0.5 font-mono text-[11px] font-semibold mr-2 ${
                              isAlert
                                ? "bg-alertCrimson/20 text-alertCrimson border border-alertCrimson/50"
                                : ev.severity === "INFO"
                                ? "bg-cyberCyan/15 text-cyberCyan border border-cyberCyan/40"
                                : "bg-cyberGreen/15 text-cyberGreen border border-cyberGreen/40"
                            }`}
                          >
                            {isAlert ? "SUSPICIOUS" : ev.severity}
                          </span>
                          <span className="text-xs text-[#B8CAD4]">{ev.reason}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </HudPanel>
      </div>
    </div>
  );
};
