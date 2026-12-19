/** @type {import('tailwindcss').Config} */
// Theme: strictly white / black / grey.
// The components were written against a dark palette (slate-950 = page, slate-50 = text,
// cyan = accent). Rather than rewriting every class, the palette is remapped so the same
// class names render as a greyscale light theme:
//   slate-950 -> white page, slate-900 -> light grey panels, slate-50/100 -> near-black text,
//   cyan (accent) -> black / dark grey.
// Status colours (rose / amber / emerald) and secondary accents are also greyscale:
//   critical = black, warning = mid grey, healthy = light grey. Labels carry the meaning.
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter"', "ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      borderColor: { DEFAULT: "#e5e5e5" },
      ringColor: { DEFAULT: "#737373" },
      colors: {
        console: {
          bg: "#ffffff",
          card: "#f5f5f5",
          border: "#e5e5e5",
        },
        // Inverted greyscale: low numbers = dark text, high numbers = light surfaces
        slate: {
          50: "#0a0a0a",
          100: "#171717",
          200: "#262626",
          300: "#404040",
          400: "#525252",
          500: "#737373",
          600: "#a3a3a3",
          700: "#d4d4d4",
          800: "#e5e5e5",
          900: "#f5f5f5",
          950: "#ffffff",
        },
        // Accent: black / dark grey
        cyan: {
          50: "#fafafa",
          100: "#f5f5f5",
          200: "#404040",
          300: "#262626",
          400: "#171717",
          500: "#0a0a0a",
          600: "#0a0a0a",
          700: "#0a0a0a",
          800: "#e5e5e5",
          900: "#f0f0f0",
          950: "#f5f5f5",
        },
        // Tailwind's default cool greys (placeholders, default borders) -> neutral greys
        gray: { 200: "#e5e5e5", 400: "#a3a3a3" },
        // Secondary accents folded into greys
        sky: { 300: "#404040", 400: "#525252", 500: "#737373" },
        indigo: { 300: "#404040", 400: "#525252", 500: "#737373" },
        purple: { 300: "#404040", 400: "#525252", 500: "#737373" },
        // Status colours as greys
        rose: { 300: "#262626", 400: "#0a0a0a", 500: "#0a0a0a", 950: "#e5e5e5" },
        amber: { 300: "#404040", 400: "#525252", 500: "#737373", 950: "#f0f0f0" },
        emerald: { 200: "#525252", 300: "#525252", 400: "#737373", 500: "#8a8a8a", 950: "#f5f5f5" },
      },
    },
  },
  plugins: [],
};
