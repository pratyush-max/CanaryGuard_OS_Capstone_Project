"use client";

import React from "react";

interface HudPanelProps {
  title: string;
  subtitle?: string;
  badgeText?: string;
  badgeTone?: "emerald" | "cyan" | "gold" | "crimson" | "grey";
  variant?: "default" | "emerald" | "gold" | "crimson";
  className?: string;
  headerRight?: React.ReactNode;
  children: React.ReactNode;
}

const BADGE_STYLES: Record<NonNullable<HudPanelProps["badgeTone"]>, string> = {
  emerald: "border-cyberGreen/45 bg-cyberGreen/12 text-cyberGreen",
  cyan: "border-cyberCyan/45 bg-cyberCyan/12 text-cyberCyan",
  gold: "border-canaryGold/50 bg-canaryGold/15 text-canaryGold",
  crimson: "border-alertCrimson/60 bg-alertCrimson/18 text-alertCrimson",
  grey: "border-[#4B5C66] bg-[#131B24] text-[#94A8B3]",
};

export const HudPanel: React.FC<HudPanelProps> = ({
  title,
  subtitle,
  badgeText,
  badgeTone = "cyan",
  variant = "default",
  className = "",
  headerRight,
  children,
}) => {
  const cardVariant =
    variant === "crimson"
      ? "cg-card cg-card-crimson"
      : variant === "gold"
      ? "cg-card cg-card-gold"
      : variant === "emerald"
      ? "cg-card cg-card-emerald"
      : "cg-card";

  const indicatorColor =
    variant === "crimson"
      ? "bg-alertCrimson"
      : variant === "gold"
      ? "bg-canaryGold"
      : variant === "emerald"
      ? "bg-cyberGreen"
      : "bg-cyberCyan";

  return (
    <section className={`${cardVariant} flex flex-col min-w-0 ${className}`}>
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 bg-[#070C12]/90 px-4 py-3 rounded-t-lg">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className={`h-4 w-1 rounded-full shrink-0 ${indicatorColor}`} />
          <div className="min-w-0">
            <h2 className="font-tactical text-base font-bold tracking-wide text-[#E6F1F5]">
              {title}
            </h2>
            {subtitle && (
              <p className="text-xs text-[#8A9EA8] mt-0.5">{subtitle}</p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {badgeText && (
            <span
              className={`rounded border px-2.5 py-0.5 font-mono text-xs font-semibold ${BADGE_STYLES[badgeTone]}`}
            >
              {badgeText}
            </span>
          )}
          {headerRight}
        </div>
      </header>

      <div className="flex-1 min-w-0 p-4">{children}</div>
    </section>
  );
};
