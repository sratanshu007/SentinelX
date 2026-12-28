import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: ['class'],
  content: ['./src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: '#080D18',
        sidebar: '#0D1422',
        card: '#111B2D',
        surface: '#172338',
        border: '#1E2D45',
        accent: '#38BDF8',
        indigoAccent: '#818CF8',
        success: '#22C55E',
        warning: '#F59E0B',
        high: '#F97316',
        critical: '#EF4444',
        ink: '#F1F5F9',
        muted: '#94A3B8',
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};

export default config;
