"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { KernelHeader } from "@/components/KernelHeader";
import { SystemBootSequence } from "@/components/SystemBootSequence";
import { OverviewSection } from "@/components/OverviewSection";
import { CanaryProtectionSection } from "@/components/CanaryProtectionSection";
import { ThreatActivitySection } from "@/components/ThreatActivitySection";
import { ProcessControlSection } from "@/components/ProcessControlSection";
import { BackupRecoverySection } from "@/components/BackupRecoverySection";
import { IntrusionOverlay } from "@/components/IntrusionOverlay";
import { RootTerminal } from "@/components/RootTerminal";
import type {
  BackendDashboardState,
  ConsoleEntry,
  NavSectionId,
} from "@/types/canaryguard";

const BOOT_STORAGE_KEY = "canaryguard_boot_completed_v2";

const nowTimeStr = () => new Date().toTimeString().slice(0, 8);

export default function CanaryGuardDashboard() {
  // Show brief boot sequence at most once per browser session (never on tab switch)
  const [showBoot, setShowBoot] = useState<boolean>(false);
  const [bootChecked, setBootChecked] = useState<boolean>(false);

  const [activeSection, setActiveSection] = useState<NavSectionId>("OVERVIEW");
  const [consoleOpen, setConsoleOpen] = useState<boolean>(false);

  // Live Backend State (never fabricated)
  const [backendConnected, setBackendConnected] = useState<boolean>(false);
  const [dashboardState, setDashboardState] = useState<BackendDashboardState | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const busyRef = useRef<boolean>(false);

  // Feedback Banner
  const [feedback, setFeedback] = useState<{
    tone: "success" | "warning" | "error";
    message: string;
  } | null>(null);

  // Confirmation Modals for Destructive / Reset Operations
  const [initModalOpen, setInitModalOpen] = useState<boolean>(false);
  const [killModalOpen, setKillModalOpen] = useState<boolean>(false);
  const [restoreModalOpen, setRestoreModalOpen] = useState<boolean>(false);

  // Optional Collapsible Command Console Entries
  const [consoleEntries, setConsoleEntries] = useState<ConsoleEntry[]>([
    {
      id: "welcome-1",
      timestamp: "00:00:00",
      tone: "info",
      text: "CanaryGuard Command Console ready. Type 'help' or use the quick-action buttons above.",
    },
  ]);

  useEffect(() => {
    try {
      const alreadySeen = window.sessionStorage.getItem(BOOT_STORAGE_KEY) === "1";
      const prefersReduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
      if (!alreadySeen && !prefersReduced) {
        setShowBoot(true);
      }
    } catch {
      setShowBoot(false);
    } finally {
      setBootChecked(true);
    }
  }, []);

  const handleBootComplete = useCallback(() => {
    try {
      window.sessionStorage.setItem(BOOT_STORAGE_KEY, "1");
    } catch {
      // Ignore storage errors
    }
    setShowBoot(false);
  }, []);

  const appendConsole = useCallback(
    (text: string, tone: ConsoleEntry["tone"] = "info") => {
      setConsoleEntries((prev) => [
        ...prev.slice(-80),
        {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          timestamp: nowTimeStr(),
          tone,
          text,
        },
      ]);
    },
    []
  );

  const showToast = useCallback(
    (message: string, tone: "success" | "warning" | "error" = "success") => {
      setFeedback({ tone, message });
    },
    []
  );

  useEffect(() => {
    if (!feedback) return;
    const t = setTimeout(() => setFeedback(null), 7000);
    return () => clearTimeout(t);
  }, [feedback]);

  // Poll live Python Flask `/api/status`
  const refreshStatus = useCallback(async () => {
    try {
      const resp = await fetch("/api/status", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = await resp.json();
      if (json?.ok && json?.data) {
        setBackendConnected(true);
        setDashboardState(json.data as BackendDashboardState);
      } else {
        setBackendConnected(false);
      }
    } catch {
      setBackendConnected(false);
    }
  }, []);

  useEffect(() => {
    refreshStatus();
    const id = setInterval(refreshStatus, 1000);
    return () => clearInterval(id);
  }, [refreshStatus]);

  // Synchronous ref lock + state loading indicator to prevent repeated/duplicate requests
  const runApiAction = useCallback(
    async (
      actionKey: string,
      endpoint: string,
      body: Record<string, unknown> = {}
    ) => {
      if (busyRef.current) return { ok: false, payload: null };
      busyRef.current = true;
      setBusyAction(actionKey);

      try {
        const resp = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        const payload = await resp.json().catch(() => ({}));
        await refreshStatus();

        if (!resp.ok || !payload.ok) {
          const errMsg = payload.error || `Request failed (HTTP ${resp.status}).`;
          showToast(errMsg, "error");
          appendConsole(`ERROR: ${errMsg}`, "error");
          return { ok: false, payload };
        }

        const okMsg = payload.message || "Operation confirmed by backend.";
        showToast(okMsg, actionKey === "attack" ? "warning" : "success");
        appendConsole(okMsg, actionKey === "attack" ? "warning" : "success");
        return { ok: true, payload };
      } catch (err) {
        const msg = `Failed to communicate with Flask API at 127.0.0.1:5000 (${
          err instanceof Error ? err.message : String(err)
        }).`;
        showToast(msg, "error");
        appendConsole(msg, "error");
        return { ok: false, payload: null };
      } finally {
        busyRef.current = false;
        setBusyAction(null);
      }
    },
    [refreshStatus, showToast, appendConsole]
  );

  const handleConfirmInitialize = useCallback(() => {
    setInitModalOpen(false);
    runApiAction("init", "/api/initialize", { sample_count: 100 });
  }, [runApiAction]);

  const handleStartMonitoring = useCallback(() => {
    runApiAction("monitor_start", "/api/monitor/start");
  }, [runApiAction]);

  const handleStopMonitoring = useCallback(() => {
    runApiAction("monitor_stop", "/api/monitor/stop");
  }, [runApiAction]);

  const handleCreateBackup = useCallback(() => {
    runApiAction("backup", "/api/backup");
  }, [runApiAction]);

  const handleNormalEdit = useCallback(() => {
    runApiAction("normal", "/api/simulate/normal");
  }, [runApiAction]);

  const handleSimulateAttack = useCallback(() => {
    runApiAction("attack", "/api/simulate/attack", {
      max_files: 60,
      delay_seconds: 0.04,
    });
  }, [runApiAction]);

  const handleResumeProcess = useCallback(() => {
    runApiAction("resume", "/api/process/resume");
  }, [runApiAction]);

  const handleConfirmKill = useCallback(() => {
    setKillModalOpen(false);
    runApiAction("kill", "/api/process/kill", { confirmed: true });
  }, [runApiAction]);

  const handleConfirmRestore = useCallback(() => {
    setRestoreModalOpen(false);
    runApiAction("restore", "/api/restore");
  }, [runApiAction]);

  const handleConsoleCommand = useCallback(
    (raw: string) => {
      appendConsole(`canaryguard> ${raw}`, "command");
      const cmd = raw.trim().toLowerCase();

      if (cmd === "clear") {
        setConsoleEntries([]);
        return;
      }

      if (cmd === "help") {
        appendConsole(
          [
            "Supported Commands (all connected to the live Python Flask backend):",
            "  status         — Print current monitoring, canary, process & backup state",
            "  init           — Open confirmation dialog to reset sandbox (100 sample + 5 decoys)",
            "  monitor start  — Start Python Watchdog file monitoring",
            "  monitor stop   — Stop Python Watchdog file monitoring",
            "  backup         — Create backup snapshot and SHA-256 manifest",
            "  normal         — Modify 1 ordinary sample file (verifies normal activity)",
            "  attack         — Launch safe mock attack simulator subprocess",
            "  resume         — Resume suspended simulator process (SIGCONT)",
            "  kill           — Open confirmation dialog to terminate simulator (SIGKILL)",
            "  restore        — Open confirmation dialog to restore & verify SHA-256 backup",
            "  clear          — Clear console output",
          ].join("\n"),
          "info"
        );
        return;
      }

      if (!backendConnected || !dashboardState) {
        appendConsole(
          "Flask backend is disconnected. Start 'python app.py' on 127.0.0.1:5000 first.",
          "error"
        );
        return;
      }

      if (cmd === "status") {
        appendConsole(
          [
            `Monitoring      : ${dashboardState.monitoring_active ? "Active" : "Inactive"} (${dashboardState.observer_backend || "inotify"})`,
            `Protected Files : ${dashboardState.protected_folder.sample_files} sample + ${dashboardState.canaries.total_canaries} canary decoys`,
            `Canary Status   : ${dashboardState.canaries.intact_canaries}/${dashboardState.canaries.total_canaries} Intact`,
            `Incidents       : ${dashboardState.incidents_total}`,
            `Tracked Process : ${
              dashboardState.process.pid
                ? `PID ${dashboardState.process.pid} (${dashboardState.process.status_label})`
                : "None"
            }`,
            `Last Backup     : ${
              dashboardState.backup.has_backup
                ? `${dashboardState.backup.total_backed_up} files (${dashboardState.backup.backup_created_at})`
                : "No backup created"
            }`,
          ].join("\n"),
          "success"
        );
        return;
      }

      if (cmd === "init") {
        setInitModalOpen(true);
        appendConsole("Opened confirmation dialog for sandbox initialization.", "warning");
        return;
      }
      if (cmd === "monitor start") {
        handleStartMonitoring();
        return;
      }
      if (cmd === "monitor stop") {
        handleStopMonitoring();
        return;
      }
      if (cmd === "backup") {
        handleCreateBackup();
        return;
      }
      if (cmd === "normal") {
        handleNormalEdit();
        return;
      }
      if (cmd === "attack") {
        handleSimulateAttack();
        return;
      }
      if (cmd === "resume") {
        handleResumeProcess();
        return;
      }
      if (cmd === "kill") {
        if (!dashboardState.process.is_alive) {
          appendConsole("No active tracked simulator process to terminate.", "warning");
          return;
        }
        setKillModalOpen(true);
        appendConsole("Opened confirmation dialog for SIGKILL termination.", "warning");
        return;
      }
      if (cmd === "restore") {
        if (!dashboardState.backup.has_backup) {
          appendConsole("No backup snapshot exists yet. Run 'backup' first.", "warning");
          return;
        }
        setRestoreModalOpen(true);
        appendConsole("Opened confirmation dialog for SHA-256 backup restoration.", "info");
        return;
      }

      appendConsole(
        `Unknown command '${raw}'. Type 'help' to see supported commands.`,
        "error"
      );
    },
    [
      appendConsole,
      backendConnected,
      dashboardState,
      handleStartMonitoring,
      handleStopMonitoring,
      handleCreateBackup,
      handleNormalEdit,
      handleSimulateAttack,
      handleResumeProcess,
    ]
  );

  return (
    <div className="min-h-screen w-full overflow-x-hidden cyber-grid-bg text-[#E6F1F5] flex flex-col">
      {/* Automatic ~1.8s Boot Sequence (Once per session, never on tab switches) */}
      {bootChecked && showBoot && (
        <SystemBootSequence onComplete={handleBootComplete} />
      )}

      {/* Top Navigation & Status Header */}
      <KernelHeader
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        backendConnected={backendConnected}
        monitoringActive={dashboardState?.monitoring_active ?? false}
        incidentCount={dashboardState?.incidents_total ?? 0}
        compromisedCanaries={dashboardState?.canaries.compromised_canaries ?? 0}
        consoleOpen={consoleOpen}
        onToggleConsole={() => setConsoleOpen((v) => !v)}
      />

      {/* Main Responsive Content Container */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 sm:px-6 py-6 space-y-6 min-w-0">
        {!backendConnected && (
          <div className="rounded-lg border border-canaryGold/55 bg-canaryGold/12 px-4 py-3 text-sm text-canaryGold">
            <strong>Python Backend Not Detected:</strong> Could not reach{" "}
            <code>http://127.0.0.1:5000/api/status</code>. Start{" "}
            <code>python app.py</code> in a Linux / WSL2 Ubuntu terminal to activate live monitoring, process containment, and backup actions.
          </div>
        )}

        {feedback && (
          <div
            role="status"
            className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm font-medium ${
              feedback.tone === "error"
                ? "border-alertCrimson/60 bg-alertCrimson/15 text-alertCrimson"
                : feedback.tone === "warning"
                ? "border-canaryGold/55 bg-canaryGold/15 text-canaryGold"
                : "border-cyberGreen/50 bg-cyberGreen/12 text-cyberGreen"
            }`}
          >
            <span className="break-words">{feedback.message}</span>
            <button
              type="button"
              onClick={() => setFeedback(null)}
              className="shrink-0 text-xs underline opacity-80 hover:opacity-100"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Optional Collapsible Command Console */}
        <RootTerminal
          open={consoleOpen}
          onClose={() => setConsoleOpen(false)}
          entries={consoleEntries}
          backendConnected={backendConnected}
          onExecuteCommand={handleConsoleCommand}
        />

        {/* Five Primary Navigation Sections */}
        {activeSection === "OVERVIEW" && (
          <OverviewSection
            state={dashboardState}
            backendConnected={backendConnected}
            busyAction={busyAction}
            onRequestInitializeSandbox={() => setInitModalOpen(true)}
            onStartMonitoring={handleStartMonitoring}
            onStopMonitoring={handleStopMonitoring}
            onCreateBackup={handleCreateBackup}
            onNormalEdit={handleNormalEdit}
            onSimulateAttack={handleSimulateAttack}
            onNavigate={setActiveSection}
            onOpenRestoreModal={() => setRestoreModalOpen(true)}
          />
        )}

        {activeSection === "CANARY_PROTECTION" && (
          <CanaryProtectionSection
            state={dashboardState}
            backendConnected={backendConnected}
            busyAction={busyAction}
            onRequestReinitializeSandbox={() => setInitModalOpen(true)}
          />
        )}

        {activeSection === "THREAT_ACTIVITY" && (
          <ThreatActivitySection state={dashboardState} />
        )}

        {activeSection === "PROCESS_CONTROL" && (
          <ProcessControlSection
            state={dashboardState}
            backendConnected={backendConnected}
            busyAction={busyAction}
            onResumeProcess={handleResumeProcess}
            onRequestTerminateProcess={() => setKillModalOpen(true)}
            onSimulateAttack={handleSimulateAttack}
          />
        )}

        {activeSection === "BACKUP_RECOVERY" && (
          <BackupRecoverySection
            state={dashboardState}
            backendConnected={backendConnected}
            busyAction={busyAction}
            onCreateBackup={handleCreateBackup}
            onRequestRestoreBackup={() => setRestoreModalOpen(true)}
          />
        )}
      </main>

      <footer className="border-t border-white/10 bg-[#05090E] py-3 px-4 sm:px-6 text-xs text-[#8A9EA8]">
        <div className="mx-auto max-w-7xl flex flex-wrap items-center justify-between gap-2">
          <span>
            CanaryGuard — Linux User-Space File-System Threat Detection &amp; Process Containment
          </span>
          <span className="font-mono break-all">
            Sandbox: {dashboardState?.protected_folder.path || "data/protected"}
          </span>
        </div>
      </footer>

      {/* Confirmation Modals for Initialize Sandbox, SIGKILL Termination, and Restore Backup */}
      <IntrusionOverlay
        initModalOpen={initModalOpen}
        onCancelInit={() => setInitModalOpen(false)}
        onConfirmInit={handleConfirmInitialize}
        killModalOpen={killModalOpen}
        trackedPid={dashboardState?.process.pid ?? null}
        trackedName={dashboardState?.process.process_name ?? null}
        onCancelKill={() => setKillModalOpen(false)}
        onConfirmKill={handleConfirmKill}
        restoreModalOpen={restoreModalOpen}
        backupCount={dashboardState?.backup.total_backed_up ?? 0}
        backupTimestamp={dashboardState?.backup.backup_created_at ?? null}
        onCancelRestore={() => setRestoreModalOpen(false)}
        onConfirmRestore={handleConfirmRestore}
      />
    </div>
  );
}
