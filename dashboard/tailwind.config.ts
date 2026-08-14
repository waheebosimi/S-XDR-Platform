import type { Config } from "tailwindcss";

export default {
    content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
    theme: {
        extend: {
            fontFamily: { sans: ["var(--font-sans)", "system-ui", "Segoe UI", "Arial", "sans-serif"] },
            boxShadow: { soft: "0 10px 30px rgba(15, 23, 42, 0.08)" }
        }
    },
    plugins: []
} satisfies Config;