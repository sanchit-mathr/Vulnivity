/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        // Vulnivity brand palette
        surface: {
          900: "#0d1117",
          800: "#161b22",
          700: "#21262d",
          600: "#30363d",
          500: "#484f58",
        },
        accent: {
          DEFAULT: "#58a6ff",
          hover: "#79b8ff",
        },
        severity: {
          critical: "#ff4444",
          high: "#ff8800",
          medium: "#ffcc00",
          low: "#44aaff",
          informational: "#aaaaaa",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "Fira Code", "monospace"],
      },
    },
  },
  plugins: [],
}
