"use client";

import React, { useEffect, useRef, useState } from "react";
import { ChevronDown, Terminal } from "lucide-react";
import type { ConsoleEntry } from "@/types/canaryguard";

interface CommandConsoleProps {
  open: boolean;
  onClose: () => void;
  entries: ConsoleEntry[];
  backendConnected: boolean;
  onExecuteCommand: (rawCommand: string) => void;
}

const SUPPORTED_COMMANDS: { cmd: string; label: string; desc: string }[] = [
  { cmd: "status", label: "Status", desc: "Show live monitoring, canary & backup summary" },
  { cmd: "init", label: "Init Sandbox", desc: "Reset 100 sample files + 5 canary decoys" },
  { cmd: "backup", label: "Create Backup", desc: "Snapshot protected files & compute SHA-256" },
  { cmd: "normal", label: "Normal Edit", desc: "Modify 1 ordinary file (0 false alerts)" },
  { cmd: "attack", label: "Simulate Attack", desc: "Run safe mock file-burst subprocess" },
  { cmd: "resume", label: "Resume PID", desc: "Send SIGCONT to suspended simulator" },
  { cmd: "kill", label: "Terminate PID", desc: "Confirm & send SIGKILL to simulator" },
  { cmd: "restore", label: "Restore Backup", desc: "Confirm & restore files with SHA-256 check" },
  { cmd: "clear", label: "Clear", desc: "Clear console output" },
];

const TONE_STYLE: Record<ConsoleEntry["tone"], string> = {
  info: "text-[#C8D9E2]",
  success: "text-cyberGreen",
  warning: "text-canaryGold",
  error: "text-alertCrimson font-semibold",
  command: "text-cyberCyan font-bold",
};

/**
 * Optional, collapsible Command Console (replaces misleading "Root Terminal").
 * Supports ONLY real, implemented commands wired to the Flask backend.
 */
export const RootTerminal: React.FC<CommandConsoleProps> = ({
  open,
  onClose,
  entries,
  backendConnected,
  onExecuteCommand,
}) => {
  const [input, setInput] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (open && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [entries, open]);

  if (!open) return null;

  const submit = (cmd: string) => {
    const trimmed = cmd.trim();
    if (!trimmed) return;
    onExecuteCommand(trimmed);
    setInput("");
  };

  return (
    <section
      aria-label="Command Console"
      className="cg-card border-cyberCyan/35 overflow-hidden"
    >
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 bg-[#070D14] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-cyberCyan" />
          <h2 className="font-tactical text-sm font-bold tracking-wide text-[#E6F1F5]">
            COMMAND CONSOLE
          </h2>
          <span className="text-xs text-[#8A9EA8]">
            (Optional shortcut console connected to Flask API)
          </span>
        </div>

        <button
          type="button"
          onClick={onClose}
          className="inline-flex items-center gap-1 rounded border border-white/15 bg-[#0C141D] px-2.5 py-1 text-xs text-[#C8D9E2] hover:border-white/35"
        >
          <ChevronDown className="h-3.5 w-3.5" />
          <span>Collapse Console</span>
        </button>
      </header>

      {/* Simple Command Guide & Clickable Controls */}
      <div className="border-b border-white/10 bg-[#060B11] px-4 py-3 space-y-2">
        <div className="text-xs text-[#94A8B3]">
          <strong className="text-[#E6F1F5]">Quick Actions (no memorization needed):</strong>{" "}
          Click any button below or type <code>help</code>, <code>status</code>,{" "}
          <code>init</code>, <code>monitor start</code>, <code>monitor stop</code>,{" "}
          <code>backup</code>, <code>normal</code>, <code>attack</code>, <code>resume</code>,{" "}
          <code>kill</code>, <code>restore</code>, or <code>clear</code>.
        </div>
        <div className="flex flex-wrap gap-1.5">
          {SUPPORTED_COMMANDS.map((item) => (
            <button
              key={item.cmd}
              type="button"
              disabled={!backendConnected && item.cmd !== "clear" && item.cmd !== "help"}
              onClick={() => submit(item.cmd)}
              title={item.desc}
              className="rounded border border-cyberCyan/35 bg-[#0B131C] px-2.5 py-1 font-mono text-xs text-cyberCyan hover:bg-cyberCyan/15 disabled:opacity-40 transition-colors"
            >
              {item.label} ({item.cmd})
            </button>
          ))}
        </div>
      </div>

      {/* Console Log Output */}
      <div
        ref={scrollRef}
        className="hud-scroll max-h-52 overflow-y-auto bg-[#04070B] px-4 py-3 font-mono text-xs space-y-1.5"
      >
        {entries.map((entry) => (
          <div key={entry.id} className="whitespace-pre-wrap break-words leading-relaxed">
            <span className="text-[#6E828D] mr-2">[{entry.timestamp}]</span>
            <span className={TONE_STYLE[entry.tone]}>{entry.text}</span>
          </div>
        ))}
      </div>

      {/* Input Row */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit(input);
        }}
        className="flex items-center gap-2 border-t border-white/10 bg-[#070C12] px-4 py-2.5 font-mono text-xs"
      >
        <span className="font-bold text-cyberGreen shrink-0">canaryguard&gt;</span>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Type a command (e.g., status, normal, attack, restore) and press Enter..."
          aria-label="Command console input"
          className="w-full bg-transparent text-xs text-[#E6F1F5] placeholder:text-[#6E828D] focus:outline-none"
        />
        <button
          type="submit"
          className="rounded border border-cyberGreen/45 bg-cyberGreen/12 px-3 py-1 text-xs font-semibold text-cyberGreen hover:bg-cyberGreen/25"
        >
          Run
        </button>
      </form>
    </section>
  );
};
