"use client";

import React from "react";
import { Loader2, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { HudPanel } from "./ui/HudPanel";
import { InfoTooltip } from "./ui/InfoTooltip";
import type { BackendDashboardState } from "@/types/canaryguard";

interface CanaryProtectionSectionProps {
  state: BackendDashboardState | null;
  backendConnected: boolean;
  busyAction: string | null;
  onRequestReinitializeSandbox: () => void;
}

export const CanaryProtectionSection: React.FC<CanaryProtectionSectionProps> = ({
  state,
  backendConnected,
  busyAction,
  onRequestReinitializeSandbox,
}) => {
  const canaries = state?.canaries.files ?? [];
  const intactCount = state?.canaries.intact_canaries ?? 0;
  const totalCount = state?.canaries.total_canaries ?? 0;
  const compromisedCount = state?.canaries.compromised_canaries ?? 0;
  const recentEvents = state?.recent_events ?? [];
  const incidents = state?.incidents ?? [];

  const getLastEventForCanary = (relPath: string, status: string, createdAt: string): string => {
    const matchedEvent = recentEvents.find(
      (ev) => ev.file_path === relPath || ev.file_path.includes(relPath)
    );
    if (matchedEvent) {
      return `${matchedEvent.event_type.toUpperCase()} at ${matchedEvent.timestamp}`;
    }
    const matchedIncident = incidents.find(
      (inc) => inc.file_path === relPath || inc.file_path.includes(relPath)
    );
    if (matchedIncident) {
      return `${matchedIncident.event_type.toUpperCase()} at ${matchedIncident.timestamp}`;
    }
    return status === "INTACT"
      ? `No modifications since deployment (${createdAt})`
      : "Tampering or deletion detected on disk";
  };

  return (
    <div className="space-y-6">
      {/* Accurate, Defensible Canary Explanation Banner */}
      <HudPanel
        title="CANARY DECOY PROTECTION"
        subtitle="High-signal decoy tripwires placed inside the protected sandbox folder"
        badgeText={
          compromisedCount > 0
            ? `${compromisedCount} COMPROMISED`
            : `${intactCount}/${totalCount} INTACT`
        }
        badgeTone={compromisedCount > 0 ? "crimson" : "gold"}
        variant={compromisedCount > 0 ? "crimson" : "gold"}
        headerRight={
          <button
            type="button"
            disabled={!backendConnected || busyAction !== null}
            onClick={onRequestReinitializeSandbox}
            title="Resets all 100 sample files and regenerates the five canary decoy files (confirmation required)"
            className="inline-flex items-center gap-2 rounded-md border border-canaryGold/55 bg-[#0B1219] px-3.5 py-1.5 text-xs font-semibold text-canaryGold hover:bg-canaryGold/15 disabled:opacity-45 transition-colors"
          >
            {busyAction === "init" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            <span>
              {busyAction === "init" ? "Reinitializing..." : "Reinitialize Sandbox"}
            </span>
          </button>
        }
      >
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-sm text-[#D0E0E8] leading-relaxed">
          <div className="lg:col-span-2 space-y-2">
            <p>
              <strong>How canary files work:</strong> CanaryGuard places five synthetic decoy files (such as placeholder credential notes, payroll spreadsheets, and SQL dumps) across <code>data/protected/</code> and records their initial SHA-256 digests in SQLite.
            </p>
            <p>
              <strong>Detection model:</strong> Canary modifications are treated as high-signal security events because these decoy files have no expected legitimate workflow. Detection is evaluated alongside other file activity such as modification burst volume, event frequency, and Shannon entropy.
            </p>
          </div>
          <div className="rounded-lg border border-white/10 bg-[#070C12] p-3.5 text-xs space-y-1.5">
            <div className="font-semibold text-canaryGold">Sandbox Reset Behavior</div>
            <p className="text-[#94A8B3]">
              <strong>Reinitialize Sandbox</strong> calls <code>POST /api/initialize</code>, which resets all 100 sample files, generates five fresh canary decoys, and clears prior sandbox incident records after confirmation.
            </p>
          </div>
        </div>
      </HudPanel>

      {/* Canary Files Table */}
      <HudPanel
        title="DEPLOYED CANARY DECOY FILES"
        subtitle="Registered decoy file paths, SHA-256 integrity status, and last observed event"
        badgeText={`${totalCount} DECOYS REGISTERED`}
        badgeTone="cyan"
      >
        {canaries.length === 0 ? (
          <div className="py-10 text-center text-sm text-[#8A9EA8]">
            No canary files found. Click <strong>Reinitialize Sandbox</strong> above to generate the test files and decoys.
          </div>
        ) : (
          <div className="overflow-x-auto hud-scroll">
            <table className="w-full text-left border-collapse text-sm">
              <thead className="bg-[#080E15] text-xs uppercase text-[#8A9EA8] border-b border-white/10">
                <tr>
                  <th className="py-3 px-3.5">#</th>
                  <th className="py-3 px-3.5">Decoy File Path</th>
                  <th className="py-3 px-3.5">Purpose / Placement</th>
                  <th className="py-3 px-3.5">Protection Status</th>
                  <th className="py-3 px-3.5">Last Event</th>
                  <th className="py-3 px-3.5">
                    Original SHA-256
                    <InfoTooltip
                      term="SHA-256 Digest"
                      explanation="CanaryGuard compares each decoy file's current SHA-256 hash against this original baseline digest to detect modifications."
                    />
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-[13px]">
                {canaries.map((canary, idx) => {
                  const intact = canary.status === "INTACT";
                  const lastEv = getLastEventForCanary(
                    canary.rel_path,
                    canary.status,
                    canary.created_at
                  );
                  return (
                    <tr
                      key={canary.id}
                      className={intact ? "hover:bg-white/[0.02]" : "bg-alertCrimson/10"}
                    >
                      <td className="py-3 px-3.5 font-mono text-xs text-[#8A9EA8]">
                        0{idx + 1}
                      </td>
                      <td className="py-3 px-3.5 font-mono text-xs font-semibold text-canaryGold break-all">
                        {canary.rel_path}
                      </td>
                      <td className="py-3 px-3.5 text-xs text-[#C2D3DC]">
                        {canary.description}
                      </td>
                      <td className="py-3 px-3.5 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-0.5 font-mono text-xs font-bold ${
                            intact
                              ? "border-cyberGreen/45 bg-cyberGreen/12 text-cyberGreen"
                              : "border-alertCrimson/60 bg-alertCrimson/20 text-alertCrimson"
                          }`}
                        >
                          {intact ? (
                            <ShieldCheck className="h-3.5 w-3.5" />
                          ) : (
                            <ShieldAlert className="h-3.5 w-3.5" />
                          )}
                          {canary.status}
                        </span>
                      </td>
                      <td className="py-3 px-3.5 text-xs text-[#B8CAD4]">{lastEv}</td>
                      <td
                        className="py-3 px-3.5 font-mono text-xs text-[#8A9EA8] break-all"
                        title={canary.sha256_hash}
                      >
                        {canary.sha256_hash.slice(0, 16)}&hellip;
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
  );
};
