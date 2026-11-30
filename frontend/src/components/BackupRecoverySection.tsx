"use client";

import React from "react";
import { CheckCircle2, Database, Info, Loader2, RotateCcw, XCircle } from "lucide-react";
import { HudPanel } from "./ui/HudPanel";
import { InfoTooltip } from "./ui/InfoTooltip";
import type { BackendDashboardState } from "@/types/canaryguard";

interface BackupRecoverySectionProps {
  state: BackendDashboardState | null;
  backendConnected: boolean;
  busyAction: string | null;
  onCreateBackup: () => void;
  onRequestRestoreBackup: () => void;
}

export const BackupRecoverySection: React.FC<BackupRecoverySectionProps> = ({
  state,
  backendConnected,
  busyAction,
  onCreateBackup,
  onRequestRestoreBackup,
}) => {
  const backup = state?.backup;
  const hasBackup = Boolean(backup?.has_backup);
  const backupTimestamp = backup?.backup_created_at ?? null;
  const backedUpCount = backup?.total_backed_up ?? 0;

  const lastRec = backup?.last_recovery ?? null;
  const recoverySucceeded = lastRec?.status === "Recovery completed";

  // Check if a newer backup snapshot was taken after the last recorded restoration
  const backupIsNewerThanLastRestore = Boolean(
    backupTimestamp && lastRec?.restored_at && backupTimestamp > lastRec.restored_at
  );

  return (
    <div className="space-y-6">
      {/* 1. Backup Snapshot Status & Actions (Strictly separated from Restore metrics) */}
      <HudPanel
        title="BACKUP SNAPSHOT VAULT"
        subtitle="Isolated snapshot storage in data/backups/ outside the monitored protected folder"
        badgeText={hasBackup ? "SNAPSHOT READY" : "NO BACKUP"}
        badgeTone={hasBackup ? "emerald" : "grey"}
        variant={hasBackup ? "emerald" : "default"}
        headerRight={
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={!backendConnected || busyAction !== null}
              onClick={onCreateBackup}
              className="inline-flex items-center gap-2 rounded-md border border-canaryGold/55 bg-[#0A131C] px-3.5 py-2 text-xs font-semibold text-canaryGold hover:bg-canaryGold/15 disabled:opacity-45 transition-colors"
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
              disabled={!backendConnected || !hasBackup || busyAction !== null}
              onClick={onRequestRestoreBackup}
              title={
                hasBackup
                  ? "Restore files from the latest backup snapshot (confirmation required)"
                  : "Create a backup snapshot first"
              }
              className="inline-flex items-center gap-2 rounded-md border border-cyberGreen/60 bg-cyberGreen/15 px-4 py-2 text-xs font-bold text-cyberGreen hover:bg-cyberGreen/25 disabled:opacity-40 transition-colors"
            >
              {busyAction === "restore" ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <RotateCcw className="h-4 w-4" />
              )}
              <span>{busyAction === "restore" ? "Restoring..." : "Restore Backup"}</span>
            </button>
          </div>
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="rounded-lg border border-white/10 bg-[#070C12] p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8]">
              Last Backup Timestamp
            </div>
            <div className="mt-2 font-mono text-lg font-bold text-[#E6F1F5] break-words">
              {backupTimestamp || "No backup created yet"}
            </div>
            <p className="mt-1 text-xs text-[#8A9EA8]">
              Point-in-time snapshot saved in <code>data/backups/snapshot/</code>
            </p>
          </div>

          <div className="rounded-lg border border-white/10 bg-[#070C12] p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8]">
              Number of Files Backed Up
            </div>
            <div className="mt-2 font-display text-2xl font-bold text-cyberCyan">
              {backedUpCount}
            </div>
            <p className="mt-1 text-xs text-[#8A9EA8]">
              Recorded with original SHA-256 digests in <code>manifest.json</code>
            </p>
          </div>

          <div className="rounded-lg border border-white/10 bg-[#070C12] p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#8A9EA8] flex items-center">
              <span>Hash Integrity Method</span>
              <InfoTooltip
                term="SHA-256"
                explanation="Used to verify whether restored files match the backup byte-for-byte. Restoration is confined strictly inside data/protected/."
              />
            </div>
            <div className="mt-2 font-mono text-lg font-bold text-cyberGreen">
              SHA-256 (256-bit)
            </div>
            <p className="mt-1 text-xs text-[#8A9EA8]">
              Path-traversal validated before writing to disk
            </p>
          </div>
        </div>
      </HudPanel>

      {/* 2. Separate Last Restore Verification Report */}
      <HudPanel
        title="LAST RESTORE VERIFICATION"
        subtitle="Results from the most recent Restore Backup operation (distinct from backup creation)"
        badgeText={
          lastRec
            ? `${lastRec.status.toUpperCase()} (${lastRec.verification_rate}%)`
            : "NO RESTORE PERFORMED"
        }
        badgeTone={!lastRec ? "grey" : recoverySucceeded ? "emerald" : "crimson"}
        variant={!lastRec ? "default" : recoverySucceeded ? "emerald" : "crimson"}
      >
        {!lastRec ? (
          <div className="py-8 text-center text-sm text-[#8A9EA8]">
            No restore operation has been executed in this session yet. Creating a backup updates the snapshot above without running a restoration.
          </div>
        ) : (
          <div className="space-y-4">
            {backupIsNewerThanLastRestore && (
              <div className="flex items-start gap-2.5 rounded-md border border-cyberCyan/35 bg-cyberCyan/10 px-3.5 py-2.5 text-xs text-cyberCyan">
                <Info className="h-4 w-4 shrink-0 mt-0.5" />
                <span>
                  A newer backup snapshot (<strong>{backupTimestamp}</strong>) has been created since this earlier restoration (<strong>{lastRec.restored_at}</strong>). The metrics below reflect the previous restore run.
                </span>
              </div>
            )}

            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-lg border border-white/10 bg-[#070C12] p-4">
              <div className="flex items-center gap-3">
                {recoverySucceeded ? (
                  <CheckCircle2 className="h-7 w-7 text-cyberGreen shrink-0" />
                ) : (
                  <XCircle className="h-7 w-7 text-alertCrimson shrink-0" />
                )}
                <div>
                  <div className="text-base font-bold text-[#E6F1F5]">
                    {lastRec.status} — {lastRec.verification_rate}% SHA-256 Verified
                  </div>
                  <div className="text-xs text-[#94A8B3] mt-0.5">
                    Restore Verification Timestamp:{" "}
                    <strong className="font-mono text-[#D0E0E8]">{lastRec.restored_at}</strong>
                    {lastRec.stray_files_removed !== undefined &&
                      ` • Unauthorized stray files removed: ${lastRec.stray_files_removed}`}
                  </div>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-center">
              <div className="rounded border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8]">Files Expected</div>
                <div className="mt-1 font-mono text-xl font-bold text-[#E6F1F5]">
                  {lastRec.total_backed_up}
                </div>
              </div>
              <div className="rounded border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8]">Files Restored</div>
                <div className="mt-1 font-mono text-xl font-bold text-cyberCyan">
                  {lastRec.restored_count}
                </div>
              </div>
              <div className="rounded border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8]">Files SHA-256 Verified</div>
                <div className="mt-1 font-mono text-xl font-bold text-cyberGreen">
                  {lastRec.verified_count}
                </div>
              </div>
              <div className="rounded border border-white/10 bg-[#070C12] p-3.5">
                <div className="text-xs text-[#8A9EA8]">Failed or Mismatched Files</div>
                <div
                  className={`mt-1 font-mono text-xl font-bold ${
                    lastRec.failed_count > 0 ? "text-alertCrimson" : "text-cyberGreen"
                  }`}
                >
                  {lastRec.failed_count}
                </div>
              </div>
            </div>
          </div>
        )}
      </HudPanel>
    </div>
  );
};
