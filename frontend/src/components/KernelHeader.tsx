"use client";

import React from "react";
import {
  Activity,
  AlertTriangle,
  Cpu,
  Database,
  LayoutDashboard,
  Shield,
  Terminal,
  Wifi,
  WifiOff,
} from "lucide-react";
import type { NavSectionId } from "@/types/canaryguard";

interface KernelHeaderProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  backendConnected: boolean;
  monitoringActive: boolean;
  incidentCount: number;
  compromisedCanaries: number;
  consoleOpen: boolean;
  onToggleConsole: () => void;
}

const NAV_ITEMS: { id: NavSectionId; label: string; Icon: React.ComponentType<{ className?: string }> }[] = [
  { id: "OVERVIEW", label: "Overview", Icon: LayoutDashboard },
  { id: "CANARY_PROTECTION", label: "Canary Protection", Icon: Shield },
  { id: "THREAT_ACTIVITY", label: "Threat Activity", Icon: AlertTriangle },
  { id: "PROCESS_CONTROL", label: "Process Control", Icon: Cpu },
  { id: "BACKUP_RECOVERY", label: "Backup & Recovery", Icon: Database },
];

export const KernelHeader: React.FC<KernelHeaderProps> = ({
  activeSection,
  onSelectSection,
  backendConnected,
  monitoringActive,
  incidentCount,
  compromisedCanaries,
  consoleOpen,
  onToggleConsole,
}) => {
  // Determine top-level semantic status pill
  let statusDot = "bg-[#8A9EA8]";
  let statusBorder = "border-[#4B5C66] bg-[#101820] text-[#B8CAD4]";
  let statusLabel = "Backend Offline";

  if (backendConnected) {
    if (compromisedCanaries > 0 || incidentCount > 0) {
      statusDot = "bg-alertCrimson";
      statusBorder = "border-alertCrimson/55 bg-alertCrimson/15 text-alertCrimson";
      statusLabel = `${incidentCount} Incident${incidentCount === 1 ? "" : "s"} Recorded`;
    } else if (monitoringActive) {
      statusDot = "bg-cyberGreen";
      statusBorder = "border-cyberGreen/45 bg-cyberGreen/12 text-cyberGreen";
      statusLabel = "Monitoring Active";
    } else {
      statusDot = "bg-[#8A9EA8]";
      statusBorder = "border-[#4B5C66] bg-[#101820] text-[#B8CAD4]";
      statusLabel = "Monitoring Inactive";
    }
  }

  return (
    <header className="sticky top-0 z-30 border-b border-cyberCyan/20 bg-[#05090E]/95 backdrop-blur-md">
      <div className="mx-auto max-w-7xl px-4 sm:px-6">
        {/* Top Row: Brand Identity + Live Status Badges + Command Console Toggle */}
        <div className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-cyberGreen/40 bg-[#091219]">
              <svg width="26" height="26" viewBox="0 0 40 40" fill="none" aria-hidden="true">
                <polygon
                  points="20,2 36,10 36,26 20,38 4,26 4,10"
                  stroke="#00FF9D"
                  strokeWidth="1.8"
                  fill="rgba(0,255,157,0.08)"
                />
                <polygon
                  points="11,22 18,10 29,14 23,21 20,31"
                  stroke="#FFD000"
                  strokeWidth="1.6"
                  fill="rgba(255,208,0,0.22)"
                />
                <circle cx="24" cy="14.5" r="1.5" fill="#00E5FF" />
              </svg>
            </div>

            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-display text-base sm:text-lg font-bold tracking-wider text-[#E6F1F5]">
                  CANARYGUARD
                </span>
                <span className="rounded border border-cyberCyan/35 bg-cyberCyan/10 px-2 py-0.5 font-mono text-[11px] text-cyberCyan">
                  Linux Watchdog &amp; Process Containment
                </span>
              </div>
              <p className="text-xs text-[#8A9EA8] truncate">
                Real-Time Protected Folder Monitoring, Decoy Tripwires &amp; SHA-256 Recovery
              </p>
            </div>
          </div>

          {/* Right Status Pills & Optional Command Console Button */}
          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-xs font-medium ${
                backendConnected
                  ? "border-cyberGreen/40 bg-cyberGreen/10 text-cyberGreen"
                  : "border-canaryGold/50 bg-canaryGold/12 text-canaryGold"
              }`}
            >
              {backendConnected ? (
                <Wifi className="h-3.5 w-3.5" />
              ) : (
                <WifiOff className="h-3.5 w-3.5" />
              )}
              {backendConnected ? "Flask API Connected" : "API Disconnected"}
            </span>

            <span
              className={`inline-flex items-center gap-2 rounded border px-2.5 py-1 font-mono text-xs font-semibold ${statusBorder}`}
            >
              <span className={`h-2 w-2 rounded-full ${statusDot}`} />
              <Activity className="h-3.5 w-3.5" />
              {statusLabel}
            </span>

            <button
              type="button"
              onClick={onToggleConsole}
              aria-expanded={consoleOpen}
              className={`inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs font-semibold transition-colors ${
                consoleOpen
                  ? "border-cyberCyan bg-cyberCyan/20 text-cyberCyan"
                  : "border-white/20 bg-[#0B121A] text-[#D0E0E8] hover:border-cyberCyan/50 hover:text-cyberCyan"
              }`}
            >
              <Terminal className="h-3.5 w-3.5" />
              <span>{consoleOpen ? "Hide Console" : "Command Console"}</span>
            </button>
          </div>
        </div>

        {/* Bottom Row: Five Understandable Navigation Sections (Wraps cleanly on mobile — never clipped) */}
        <nav
          aria-label="Primary Dashboard Sections"
          className="flex flex-wrap items-center gap-1.5 py-2 md:py-0 md:gap-1 md:-mb-px"
        >
          {NAV_ITEMS.map(({ id, label, Icon }) => {
            const isActive = activeSection === id;
            const showBadge =
              (id === "THREAT_ACTIVITY" && incidentCount > 0) ||
              (id === "CANARY_PROTECTION" && compromisedCanaries > 0);

            return (
              <button
                key={id}
                type="button"
                onClick={() => onSelectSection(id)}
                className={`inline-flex items-center gap-1.5 rounded md:rounded-none md:border-b-2 px-3 py-1.5 md:px-3.5 md:py-2.5 text-xs sm:text-sm font-semibold transition-colors ${
                  isActive
                    ? "border border-cyberGreen/50 md:border-0 md:border-b-2 md:border-cyberGreen text-cyberGreen bg-cyberGreen/10"
                    : "border border-white/10 md:border-0 md:border-b-2 md:border-transparent text-[#94A8B3] hover:text-[#E6F1F5] hover:border-white/25"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{label}</span>
                {showBadge && (
                  <span className="ml-0.5 rounded-full bg-alertCrimson/25 border border-alertCrimson/60 px-1.5 py-0.2 font-mono text-[11px] text-alertCrimson">
                    {id === "CANARY_PROTECTION" ? compromisedCanaries : incidentCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
};
