'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Lock, Shield } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { Button } from '@/components/ui';

const loginSchema = z.object({
  email: z.string().email('Enter a valid SOC email address'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

type LoginFormValues = z.infer<typeof loginSchema>;

const DEV_DEMO_ACCOUNTS = [
  { label: 'Security Analyst', email: 'analyst@sentinelx.local', pwd: 'SentinelX!Analyst2026' },
  { label: 'SOC Manager', email: 'manager@sentinelx.local', pwd: 'SentinelX!SocMgr2026' },
  { label: 'Org Admin', email: 'admin@sentinelx.local', pwd: 'SentinelX!OrgAdmin2026' },
  { label: 'Read-only Auditor', email: 'auditor@sentinelx.local', pwd: 'SentinelX!Auditor2026' },
];

export default function LoginPage() {
  const { login } = useAuth();
  const router = useRouter();
  const [serverError, setServerError] = useState<string | null>(null);
  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<LoginFormValues>({ resolver: zodResolver(loginSchema) });

  const onSubmit = async (values: LoginFormValues) => {
    setServerError(null);
    try {
      await login(values.email, values.password);
      router.replace('/overview');
    } catch (e) {
      setServerError(e instanceof Error ? e.message : 'Authentication failed');
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-bg px-4">
      <div className="w-full max-w-md rounded-2xl border border-border bg-card p-6 shadow-2xl">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-accent/15 text-accent ring-1 ring-accent/40">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold text-ink">SentinelX SOC</h1>
            <p className="text-xs text-muted">Enterprise Cybersecurity Intelligence Platform</p>
          </div>
        </div>

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div>
            <label htmlFor="email" className="mb-1 block text-xs font-medium text-muted">
              Corporate Email
            </label>
            <input
              id="email"
              type="email"
              {...register('email')}
              placeholder="analyst@sentinelx.local"
              className="w-full rounded-lg border border-border bg-sidebar px-3 py-2 text-sm text-ink placeholder:text-muted/60 focus:border-accent focus:outline-none"
            />
            {errors.email && <p className="mt-1 text-xs text-critical">{errors.email.message}</p>}
          </div>

          <div>
            <label htmlFor="password" className="mb-1 block text-xs font-medium text-muted">
              Password
            </label>
            <input
              id="password"
              type="password"
              {...register('password')}
              placeholder="••••••••••••"
              className="w-full rounded-lg border border-border bg-sidebar px-3 py-2 text-sm text-ink focus:border-accent focus:outline-none"
            />
            {errors.password && <p className="mt-1 text-xs text-critical">{errors.password.message}</p>}
          </div>

          {serverError && (
            <div role="alert" className="rounded-lg border border-critical/50 bg-critical/10 px-3 py-2 text-xs text-critical">
              {serverError}
            </div>
          )}

          <Button type="submit" variant="primary" disabled={isSubmitting} className="w-full">
            <Lock className="h-4 w-4" />
            {isSubmitting ? 'Authenticating…' : 'Sign in to SOC Console'}
          </Button>
        </form>

        <div className="mt-6 border-t border-border pt-4">
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-warning">
            Development Demo Accounts (Synthetic Seed Only)
          </p>
          <div className="grid grid-cols-2 gap-2">
            {DEV_DEMO_ACCOUNTS.map((acc) => (
              <button
                key={acc.email}
                type="button"
                onClick={() => {
                  setValue('email', acc.email);
                  setValue('password', acc.pwd);
                }}
                className="rounded-lg border border-border bg-sidebar px-2.5 py-1.5 text-left text-[11px] text-muted hover:border-accent/40 hover:text-ink"
              >
                <span className="block font-semibold text-ink">{acc.label}</span>
                <span className="truncate font-mono text-[10px]">{acc.email}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
