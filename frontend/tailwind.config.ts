import type { Config } from "tailwindcss";
export default {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#0a0c10", 900: "#0f1218", 850: "#141821", 800: "#1a1f2b", 700: "#252c3a", 600: "#323a4d" },
        accent: { DEFAULT: "#6366f1", hover: "#818cf8", muted: "#4338ca" },
        sev: { critical: "#f43f5e", high: "#fb923c", medium: "#facc15", low: "#38bdf8", info: "#64748b" },
        ok: "#34d399",
      },
      fontFamily: { mono: ["ui-monospace", "SFMono-Regular", "Menlo", "monospace"] },
    },
  },
  plugins: [],
} satisfies Config;
