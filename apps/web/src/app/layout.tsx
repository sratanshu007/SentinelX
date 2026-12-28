import type { Metadata } from 'next';
import { SentinelProviders } from '@/lib/auth';
import './globals.css';

export const metadata: Metadata = {
  title: 'SentinelX — Autonomous Cybersecurity Intelligence & AI SOC',
  description: 'Enterprise security operations, explainable ML detection, evidence-backed attack graphs, and grounded AI investigation.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-bg text-ink antialiased">
        <SentinelProviders>{children}</SentinelProviders>
      </body>
    </html>
  );
}
