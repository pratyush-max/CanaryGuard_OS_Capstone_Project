"use client";

import React from "react";
import { AlertTriangle, FolderSync, RotateCcw, X } from "lucide-react";

interface ConfirmationModalsProps {
  initModalOpen: boolean;
  onCancelInit: () => void;
  onConfirmInit: () => void;

  killModalOpen: boolean;
  trackedPid: number | null;
  trackedName: string | null;
  onCancelKill: () => void;
  onConfirmKill: () => void;

  restoreModalOpen: boolean;
  backupCount: number;
  backupTimestamp: string | null;
  onCancelRestore: () => void;
  onConfirmRestore: () => void;
}

export const IntrusionOverlay: React.FC<ConfirmationModalsProps> = ({
  initModalOpen,
  onCancelInit,
  onConfirmInit,
  killModalOpen,
  trackedPid,
  trackedName,
  onCancelKill,
  onConfirmKill,
  restoreModalOpen,
  backupCount,
  backupTimestamp,
  onCancelRestore,
  onConfirmRestore,
}) => {
  return (
    <>
      {/* 1. Sandbox Initialization / Reinitialization Confirmation Modal */}
      {initModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-init-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
        >
          <div className="cg-card cg-card-gold w-full max-w-md p-6">
            <div className="flex items-start justify-between gap-3 border-b border-canaryGold/30 pb-3">
              <div className="flex items-center gap-2.5">
                <FolderSync className="h-5 w-5 text-canaryGold shrink-0" />
                <h3 id="confirm-init-title" className="text-base font-bold text-[#E6F1F5]">
                  Confirm Sandbox Initialization
                </h3>
              </div>
              <button
                type="button"
                onClick={onCancelInit}
                aria-label="Cancel initialization"
                className="text-[#8A9EA8] hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="my-4 space-y-3 text-sm text-[#C8D9E2]">
              <p>
                This action resets all <strong>100 sample files</strong> and generates the{" "}
                <strong>five canary decoys</strong> inside <code>data/protected/</code>.
              </p>
              <div className="rounded border border-white/10 bg-[#060A0F] p-3 text-xs text-[#94A8B3] space-y-1">
                <div>• Existing sandbox test files and modifications will be reset.</div>
                <div>• Recorded test incidents from the previous run will be cleared.</div>
                <div>• Create a fresh backup afterward if you plan to test restoration.</div>
              </div>
            </div>

            <div className="flex justify-end gap-2.5 pt-3 border-t border-white/10">
              <button
                type="button"
                onClick={onCancelInit}
                className="rounded-md border border-white/20 bg-[#0D151E] px-4 py-2 text-xs font-semibold text-[#D0E0E8] hover:border-white/40"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={onConfirmInit}
                className="rounded-md border border-canaryGold bg-canaryGold/20 px-4 py-2 text-xs font-bold text-canaryGold hover:bg-canaryGold hover:text-black transition-colors"
              >
                Confirm Reset Sandbox
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 2. Explicit Process Termination (SIGKILL) Confirmation Modal */}
      {killModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-kill-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
        >
          <div className="cg-card cg-card-crimson w-full max-w-md p-6">
            <div className="flex items-start justify-between gap-3 border-b border-alertCrimson/30 pb-3">
              <div className="flex items-center gap-2.5">
                <AlertTriangle className="h-5 w-5 text-alertCrimson shrink-0" />
                <h3 id="confirm-kill-title" className="text-base font-bold text-[#E6F1F5]">
                  Confirm Process Termination (SIGKILL)
                </h3>
              </div>
              <button
                type="button"
                onClick={onCancelKill}
                aria-label="Cancel termination"
                className="text-[#8A9EA8] hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="my-4 space-y-3 text-sm text-[#C8D9E2]">
              <p>
                Permanently terminate the tracked simulator subprocess using POSIX{" "}
                <code>SIGKILL</code>?
              </p>
              <div className="rounded border border-white/10 bg-[#060A0F] p-3 font-mono text-xs space-y-1">
                <div>
                  Target PID:{" "}
                  <strong className="text-cyberCyan">
                    {trackedPid !== null ? `PID ${trackedPid}` : "Tracked Subprocess"}
                  </strong>
                </div>
                <div>
                  Process:{" "}
                  <strong className="text-white">
                    {trackedName || "python (mock_attack.py)"}
                  </strong>
                </div>
              </div>
              <p className="text-xs text-[#8A9EA8]">
                <code>SIGKILL</code> immediately stops and reaps the child test process so it cannot resume. Modified sandbox files can be restored from backup afterward.
              </p>
            </div>

            <div className="flex justify-end gap-2.5 pt-3 border-t border-white/10">
              <button
                type="button"
                onClick={onCancelKill}
                className="rounded-md border border-white/20 bg-[#0D151E] px-4 py-2 text-xs font-semibold text-[#D0E0E8] hover:border-white/40"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={onConfirmKill}
                className="rounded-md border border-alertCrimson bg-alertCrimson/25 px-4 py-2 text-xs font-bold text-alertCrimson hover:bg-alertCrimson hover:text-black transition-colors"
              >
                Confirm Terminate (SIGKILL)
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 3. Explicit Backup Restoration Confirmation Modal */}
      {restoreModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-restore-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
        >
          <div className="cg-card cg-card-emerald w-full max-w-md p-6">
            <div className="flex items-start justify-between gap-3 border-b border-cyberGreen/25 pb-3">
              <div className="flex items-center gap-2.5">
                <RotateCcw className="h-5 w-5 text-cyberGreen shrink-0" />
                <h3 id="confirm-restore-title" className="text-base font-bold text-[#E6F1F5]">
                  Confirm Backup Restoration
                </h3>
              </div>
              <button
                type="button"
                onClick={onCancelRestore}
                aria-label="Cancel restoration"
                className="text-[#8A9EA8] hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="my-4 space-y-3 text-sm text-[#C8D9E2]">
              <p>
                Restore protected files inside <code>data/protected/</code> from the saved backup snapshot and verify every SHA-256 hash?
              </p>
              <div className="rounded border border-white/10 bg-[#060A0F] p-3 font-mono text-xs space-y-1">
                <div>
                  Files in Snapshot: <strong className="text-cyberCyan">{backupCount} files</strong>
                </div>
                <div>
                  Backup Timestamp:{" "}
                  <strong className="text-white">{backupTimestamp || "Available"}</strong>
                </div>
              </div>
              <p className="text-xs text-[#8A9EA8]">
                Restoration operates strictly inside CanaryGuard&apos;s dedicated sandbox directory and verifies post-restore SHA-256 digests against the backup manifest.
              </p>
            </div>

            <div className="flex justify-end gap-2.5 pt-3 border-t border-white/10">
              <button
                type="button"
                onClick={onCancelRestore}
                className="rounded-md border border-white/20 bg-[#0D151E] px-4 py-2 text-xs font-semibold text-[#D0E0E8] hover:border-white/40"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={onConfirmRestore}
                className="rounded-md border border-cyberGreen bg-cyberGreen/20 px-4 py-2 text-xs font-bold text-cyberGreen hover:bg-cyberGreen hover:text-black transition-colors"
              >
                Confirm &amp; Verify SHA-256
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
