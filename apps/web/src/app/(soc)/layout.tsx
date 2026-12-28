'use client';

import { AppShell } from '@/components/AppShell';

export default function SocLayout({ children }: { children: React.ReactNode }) {
  return <AppShell>{children}</AppShell>;
}
