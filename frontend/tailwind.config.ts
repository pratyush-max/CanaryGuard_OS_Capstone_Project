import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        void: "#030507",
        panelBg: "#080D12",
        cyberGreen: "#00FF9D",
        cyberCyan: "#00E5FF",
        canaryGold: "#FFD000",
        alertCrimson: "#FF2A55",
        hudText: "#D9E7E9",
        hudMuted: "#60747D",
      },
      fontFamily: {
        display: ['"Orbitron"', '"Rajdhani"', '"Bahnschrift"', "sans-serif"],
        tactical: ['"Rajdhani"', '"Bahnschrift"', "sans-serif"],
        mono: ['"JetBrains Mono"', '"Cascadia Mono"', '"Consolas"', "monospace"],
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
      },
      boxShadow: {
        "hud-emerald": "0 0 18px rgba(0, 255, 157, 0.12), inset 0 1px 0 rgba(0, 255, 157, 0.16)",
        "hud-crimson": "0 0 22px rgba(255, 42, 85, 0.25), inset 0 1px 0 rgba(255, 42, 85, 0.3)",
        "hud-gold": "0 0 18px rgba(255, 208, 0, 0.18), inset 0 1px 0 rgba(255, 208, 0, 0.22)",
      },
    },
  },
  plugins: [],
};

export default config;
