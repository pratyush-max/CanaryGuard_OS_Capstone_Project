"use client";

import React, { useState } from "react";
import { Info } from "lucide-react";
import { HudPanel } from "./ui/HudPanel";
import { InfoTooltip } from "./ui/InfoTooltip";
import type { BackendDashboardState } from "@/types/canaryguard";

interface ThreatActivitySectionProps {
  state: BackendDashboardState | null;
}

export const ThreatActivitySection: React.FC<ThreatActivitySectionProps> = ({ state }) => {
  const [filterMode, setFilterMode] = useState<"ALL" | "SUSPICIOUS" | "NORMAL">("ALL");

  const incidents = state?.incidents ?? [];
  const allEvents = state?.recent_events ?? [];

  const filteredEvents = allEvents.filter((ev) => {
    const isSuspicious = ev.severity === "CRITICAL" || ev.severity === "HIGH";
    if (filterMode === "SUSPICIOUS") return isSuspicious;
    if (filterMode === "NORMAL") return !isSuspicious;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Educational Callout Explaining Process Attribution & Entropy */}
      <div className="cg-card border-cyberCyan/30 bg-[#071018] p-4 flex items-start gap-3 text-sm">
        <Info className="h-5 w-5 text-cyberCyan shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs sm:text-sm text-[#C6D8E2] leading-relaxed">
          <strong className="text-cyberCyan">Understanding Detection &amp; UNKNOWN PID:</strong>{" "}
          CanaryGuard combines file modification burst rate, canary decoy hits, and{" "}
          <strong>Shannon entropy</strong> (a corroborating signal only—compressed files naturally have high entropy). When CanaryGuard launches its own safe simulator subprocess, the writer PID is <strong>Confirmed</strong>. For external programs, Linux <code>inotify</code> reports file changes without writer PIDs; if the file descriptor closes before <code>/proc</code> inspection completes, PID is honestly shown as <strong>UNKNOWN PID</strong> rather than guessing.
        </div>
      </div>

      {/* Section 1: Confirmed Security Incidents from SQLite */}
      <HudPanel
        title="DETECTED SECURITY INCIDENTS (SQLITE LOG)"
        subtitle="Confirmed multi-factor anomaly alerts stored in data/canaryguard.db"
        badgeText={`${incidents.length} INCIDENT${incidents.length === 1 ? "" : "S"}`}
        badgeTone={incidents.length > 0 ? "crimson" : "emerald"}
        variant={incidents.length > 0 ? "crimson" : "default"}
      >
        {incidents.length === 0 ? (
          <div className="py-8 text-center text-sm text-[#8A9EA8]">
            No security incidents detected. Normal single-file modifications do not create alerts.
          </div>
        ) : (
          <div className="overflow-x-auto hud-scroll">
            <table className="w-full text-left border-collapse text-sm">
              <thead className="bg-[#080E15] text-xs uppercase text-[#8A9EA8] border-b border-white/10">
                <tr>
                  <th className="py-3 px-3">ID</th>
                  <th className="py-3 px-3">Time</th>
                  <th className="py-3 px-3">Affected File</th>
                  <th className="py-3 px-3">Severity</th>
                  <th className="py-3 px-3">Detection Reason</th>
                  <th className="py-3 px-3">
                    Process PID
                    <InfoTooltip
                      term="Process Attribution"
                      explanation="Confirmed when caused by CanaryGuard's tracked test subprocess. Shown as UNKNOWN PID if an external process closed the file before /proc inspection."
                    />
                  </th>
                  <th className="py-3 px-3">Entropy</th>
                  <th className="py-3 px-3">Containment &amp; Recovery</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-[13px]">
                {incidents.map((inc) => (
                  <tr key={inc.id} className="bg-alertCrimson/[0.05] hover:bg-alertCrimson/10">
                    <td className="py-3 px-3 font-mono text-xs font-bold text-alertCrimson">
                      #{inc.id}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-[#94A8B3] whitespace-nowrap">
                      {inc.timestamp}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-canaryGold break-all">
                      {inc.file_path}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span className="rounded border border-alertCrimson/60 bg-alertCrimson/20 px-2 py-0.5 font-mono text-[11px] font-bold text-alertCrimson">
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-xs text-[#E6F1F5] max-w-md leading-relaxed">
                      {inc.detection_reason}
                    </td>
                    <td className="py-3 px-3 text-xs whitespace-nowrap">
                      {inc.process_pid !== null ? (
                        <div>
                          <span className="font-mono font-bold text-cyberCyan">
                            PID {inc.process_pid}
                          </span>{" "}
                          <span className="text-[#94A8B3]">({inc.process_name || "python"})</span>
                          <div className="text-[11px] text-cyberGreen">{inc.attribution_type}</div>
                        </div>
                      ) : (
                        <div>
                          <span className="rounded border border-[#4B5C66] bg-[#121A22] px-2 py-0.5 font-mono text-[11px] text-[#B8CAD4]">
                            UNKNOWN PID
                          </span>
                          <div className="text-[11px] text-[#8A9EA8] mt-0.5">
                            {inc.attribution_type}
                          </div>
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs whitespace-nowrap">
                      {inc.entropy !== null && inc.entropy !== undefined
                        ? `${inc.entropy.toFixed(2)} b/B`
                        : "—"}
                    </td>
                    <td className="py-3 px-3 text-xs space-y-1">
                      <div className="font-semibold text-canaryGold">{inc.containment_status}</div>
                      <div
                        className={
                          inc.recovery_status.toLowerCase().includes("restored")
                            ? "text-cyberGreen"
                            : "text-[#94A8B3]"
                        }
                      >
                        {inc.recovery_status}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </HudPanel>

      {/* Section 2: All File-System Events Distinguishing Attacks from Normal Activity */}
      <HudPanel
        title="FILE SYSTEM EVENT LOG"
        subtitle="Real-time stream clearly separating detected attacks from normal file modifications"
        badgeText={`${filteredEvents.length} SHOWN`}
        badgeTone="cyan"
        headerRight={
          <div className="flex items-center gap-1.5 font-mono text-xs">
            {(["ALL", "SUSPICIOUS", "NORMAL"] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setFilterMode(mode)}
                className={`rounded border px-2.5 py-1 transition-colors ${
                  filterMode === mode
                    ? "border-cyberCyan bg-cyberCyan/20 text-cyberCyan font-bold"
                    : "border-white/15 bg-[#0A1118] text-[#94A8B3] hover:text-white"
                }`}
              >
                {mode}
              </button>
            ))}
          </div>
        }
      >
        {filteredEvents.length === 0 ? (
          <div className="py-8 text-center text-sm text-[#8A9EA8]">
            No matching file-system events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto hud-scroll max-h-[420px]">
            <table className="w-full text-left border-collapse text-sm">
              <thead className="sticky top-0 bg-[#080E15] text-xs uppercase text-[#8A9EA8] border-b border-white/10">
                <tr>
                  <th className="py-2.5 px-3">Time</th>
                  <th className="py-2.5 px-3">Classification</th>
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">File Path</th>
                  <th className="py-2.5 px-3">Entropy</th>
                  <th className="py-2.5 px-3">Detector Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-[13px]">
                {filteredEvents.map((ev, idx) => {
                  const isAttack = ev.severity === "CRITICAL" || ev.severity === "HIGH";
                  return (
                    <tr
                      key={`${ev.timestamp}-${ev.file_path}-${idx}`}
                      className={isAttack ? "bg-alertCrimson/10" : "hover:bg-white/[0.02]"}
                    >
                      <td className="py-2.5 px-3 font-mono text-xs text-[#94A8B3] whitespace-nowrap">
                        {ev.timestamp}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        {isAttack ? (
                          <span className="rounded border border-alertCrimson/60 bg-alertCrimson/20 px-2 py-0.5 font-mono text-[11px] font-bold text-alertCrimson">
                            DETECTED ATTACK
                          </span>
                        ) : (
                          <span className="rounded border border-cyberGreen/45 bg-cyberGreen/12 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyberGreen">
                            NORMAL EDIT
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-xs text-cyberCyan whitespace-nowrap">
                        {ev.event_type}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-xs text-[#E6F1F5] break-all">
                        {ev.file_path}
                        {ev.is_canary && (
                          <span className="ml-2 rounded border border-canaryGold/50 bg-canaryGold/15 px-1.5 py-0.2 text-[10px] font-bold text-canaryGold">
                            CANARY
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-xs whitespace-nowrap">
                        {ev.entropy !== null && ev.entropy !== undefined
                          ? `${ev.entropy.toFixed(2)} b/B`
                          : "—"}
                      </td>
                      <td className="py-2.5 px-3 text-xs text-[#C2D3DC]">{ev.reason}</td>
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
