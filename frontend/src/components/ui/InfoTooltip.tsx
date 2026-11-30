"use client";

import React, { useState } from "react";
import { HelpCircle } from "lucide-react";

interface InfoTooltipProps {
  term: string;
  explanation: string;
}

/**
 * Accessible beginner-friendly tooltip button that reveals a plain-English
 * explanation on hover, focus, or click without overflowing the viewport.
 */
export const InfoTooltip: React.FC<InfoTooltipProps> = ({ term, explanation }) => {
  const [open, setOpen] = useState(false);

  return (
    <span
      className="relative inline-flex items-center align-middle ml-1.5"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        aria-label={`What is ${term}?`}
        className="inline-flex items-center justify-center rounded-full text-[#8A9EA8] hover:text-cyberCyan focus:outline-none focus:ring-1 focus:ring-cyberCyan"
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </button>

      {open && (
        <span
          role="tooltip"
          className="pointer-events-none absolute bottom-full left-1/2 z-40 mb-2 w-64 -translate-x-1/2 rounded-md border border-cyberCyan/40 bg-[#070C12] p-2.5 text-left font-sans text-xs font-normal leading-relaxed text-[#E6F1F5] shadow-xl"
        >
          <strong className="block font-semibold text-cyberCyan mb-0.5">{term}</strong>
          {explanation}
        </span>
      )}
    </span>
  );
};
