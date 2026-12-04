/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          50: "#f4f7f6",
          100: "#e4ece9",
          200: "#c8d8d2",
          300: "#9fb8af",
          400: "#6f9185",
          500: "#4f7468",
          600: "#3d5c52",
          700: "#334a43",
          800: "#2c3d38",
          900: "#263430",
          950: "#131c19",
        },
        accent: {
          DEFAULT: "#0f766e",
          soft: "#ccfbf1",
          strong: "#0d9488",
          muted: "#115e59",
        },
      },
      fontFamily: {
        display: ['"Outfit"', "ui-sans-serif", "system-ui", "sans-serif"],
        sans: ['"Manrope"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "monospace"],
      },
      boxShadow: {
        shell: "0 1px 0 rgba(19, 28, 25, 0.04), 0 12px 32px -18px rgba(19, 28, 25, 0.28)",
      },
      keyframes: {
        "fade-up": {
          "0%": { opacity: "0", transform: "translateY(8px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        "soft-in": {
          "0%": { opacity: "0" },
          "100%": { opacity: "1" },
        },
        "rail-slide": {
          "0%": { opacity: "0", transform: "translateX(-6px)" },
          "100%": { opacity: "1", transform: "translateX(0)" },
        },
      },
      animation: {
        "fade-up": "fade-up 0.35s ease-out both",
        "soft-in": "soft-in 0.28s ease-out both",
        "rail-slide": "rail-slide 0.3s ease-out both",
      },
    },
  },
  plugins: [],
};
