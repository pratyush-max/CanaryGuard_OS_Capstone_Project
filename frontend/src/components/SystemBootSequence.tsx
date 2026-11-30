"use client";

import React, { useEffect, useRef, useState } from "react";
import { motion } from "framer-motion";

interface SystemBootSequenceProps {
  onComplete: () => void;
}

const BOOT_STEPS = [
  "Initializing CanaryGuard monitoring interface...",
  "Checking Python Watchdog / Linux inotify service...",
  "Verifying canary decoy registry & SHA-256 backup manifest...",
  "Opening security dashboard...",
];

/**
 * Brief (~1.8s) startup screen that ALWAYS finishes automatically.
 * - Uses a ref for `onComplete` so parent polling re-renders never reset the timer.
 * - Immediately completes if `prefers-reduced-motion` is enabled.
 * - Includes an explicit "Skip Animation" button.
 */
export const SystemBootSequence: React.FC<SystemBootSequenceProps> = ({ onComplete }) => {
  const onCompleteRef = useRef(onComplete);
  onCompleteRef.current = onComplete;

  const [stepIndex, setStepIndex] = useState<number>(1);
  const [progress, setProgress] = useState<number>(20);

  useEffect(() => {
    if (
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
    ) {
      onCompleteRef.current();
      return;
    }

    const stepInterval = setInterval(() => {
      setStepIndex((prev) => Math.min(BOOT_STEPS.length, prev + 1));
    }, 380);

    const progressInterval = setInterval(() => {
      setProgress((prev) => Math.min(100, prev + 22));
    }, 320);

    const autoDoneTimer = setTimeout(() => {
      onCompleteRef.current();
    }, 1800);

    return () => {
      clearInterval(stepInterval);
      clearInterval(progressInterval);
      clearTimeout(autoDoneTimer);
    };
  }, []);

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#030507] cyber-grid-bg p-4"
    >
      <motion.div
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.25 }}
        className="cg-card cg-card-emerald w-full max-w-lg p-6"
      >
        <div className="flex items-center justify-between gap-4 border-b border-cyberGreen/20 pb-4 mb-4">
          <div className="flex items-center gap-3">
            <svg width="36" height="36" viewBox="0 0 40 40" fill="none" aria-hidden="true">
              <polygon
                points="20,2 36,10 36,26 20,38 4,26 4,10"
                stroke="#00FF9D"
                strokeWidth="1.8"
                fill="rgba(0,255,157,0.08)"
              />
              <polygon
                points="12,22 18,10 29,14 23,21 20,31"
                stroke="#FFD000"
                strokeWidth="1.5"
                fill="rgba(255,208,0,0.2)"
              />
              <circle cx="24" cy="14.5" r="1.5" fill="#00E5FF" />
            </svg>
            <div>
              <h1 className="font-display text-base font-bold tracking-wider text-cyberGreen">
                CANARYGUARD
              </h1>
              <p className="text-xs text-[#94A8B3]">
                Linux File-System Threat Detection &amp; Process Containment
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onCompleteRef.current()}
            className="rounded border border-cyberCyan/45 bg-[#080D12] px-3 py-1.5 text-xs font-medium text-cyberCyan hover:bg-cyberCyan/15 transition-colors"
          >
            Skip Animation
          </button>
        </div>

        <div className="space-y-2 font-mono text-xs min-h-[96px]">
          {BOOT_STEPS.slice(0, stepIndex).map((line, idx) => (
            <div
              key={line}
              className={
                idx === stepIndex - 1 ? "text-cyberGreen font-medium" : "text-[#B8CAD4]"
              }
            >
              &gt; {line}
            </div>
          ))}
        </div>

        <div className="mt-4">
          <div className="flex justify-between text-xs font-mono text-[#94A8B3] mb-1.5">
            <span>Starting dashboard</span>
            <span className="text-cyberGreen">{progress}%</span>
          </div>
          <div className="h-2 w-full rounded bg-[#080D12] border border-cyberGreen/25 overflow-hidden">
            <div
              className="h-full bg-cyberGreen transition-all duration-200"
              style={{ width: `${progress}%` }}
            />
          </div>
        </div>
      </motion.div>
    </div>
  );
};
