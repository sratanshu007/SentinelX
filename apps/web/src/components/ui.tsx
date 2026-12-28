'use client';

import React from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert, X } from 'lucide-react';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { EpistemicLevel, SeverityLevel } from '@/lib/types';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className,
}: {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={cn('rounded-xl border border-border bg-card p-5 shadow-sm shadow-black/20', className)}>
      {(title || action) && (
        <header className="mb-4 flex flex-wrap items-start justify-between gap-2">
          <div>
            {title && <h2 className="text-sm font-semibold tracking-tight text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone = 'default',
  icon,
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: 'default' | 'accent' | 'critical' | 'warning' | 'success';
  icon?: React.ReactNode;
}) {
  const toneBorder =
    tone === 'critical'
      ? 'border-critical/40'
      : tone === 'warning'
        ? 'border-warning/40'
        : tone === 'success'
          ? 'border-success/35'
          : tone === 'accent'
            ? 'border-accent/35'
            : 'border-border';

  return (
    <div className={cn('rounded-xl border bg-card p-4 transition-colors hover:bg-surface/60', toneBorder)}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium uppercase tracking-wider text-muted">{label}</span>
        {icon && <span className="text-muted">{icon}</span>}
      </div>
      <div className="mt-2 font-mono text-2xl font-bold tracking-tight text-ink">{value}</div>
      {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
    </div>
  );
}

const SEV_STYLES: Record<SeverityLevel, string> = {
  critical: 'border-critical/50 bg-critical/15 text-critical',
  high: 'border-high/50 bg-high/15 text-high',
  medium: 'border-warning/50 bg-warning/15 text-warning',
  low: 'border-accent/45 bg-accent/15 text-accent',
  informational: 'border-slate-600/50 bg-slate-700/25 text-muted',
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = (severity?.toLowerCase() as SeverityLevel) || 'informational';
  const style = SEV_STYLES[key] || SEV_STYLES.informational;
  return (
    <span className={cn('inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide', style)}>
      {severity}
    </span>
  );
}

const EPISTEMIC_MAP: Record<EpistemicLevel, { label: string; style: string }> = {
  observed_fact: { label: 'Observed Fact', style: 'border-accent/40 bg-accent/10 text-accent' },
  ml_prediction: { label: 'ML Prediction', style: 'border-indigoAccent/40 bg-indigoAccent/15 text-indigoAccent' },
  ai_hypothesis: { label: 'AI Hypothesis (Unverified)', style: 'border-warning/40 bg-warning/10 text-warning' },
  analyst_conclusion: { label: 'Analyst Conclusion', style: 'border-success/40 bg-success/10 text-success' },
};

export function EpistemicBadge({ level }: { level: string }) {
  const info = EPISTEMIC_MAP[(level as EpistemicLevel) || 'observed_fact'] || EPISTEMIC_MAP.observed_fact;
  return (
    <span className={cn('inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium', info.style)}>
      {info.label}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const s = status.toLowerCase();
  const cls =
    s === 'resolved' || s === 'closed' || s === 'approved' || s === 'executed' || s === 'production' || s === 'configured' || s === 'healthy'
      ? 'border-success/40 bg-success/10 text-success'
      : s === 'pending_approval' || s === 'pending' || s === 'investigating' || s === 'containment_recommended' || s === 'staging' || s === 'experimental'
        ? 'border-warning/40 bg-warning/10 text-warning'
        : s === 'rejected' || s === 'failed' || s === 'drifted'
          ? 'border-critical/40 bg-critical/10 text-critical'
          : 'border-border bg-surface text-muted';
  return <span className={cn('inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize', cls)}>{status.replace(/_/g, ' ')}</span>;
}

export function Button({
  variant = 'secondary',
  size = 'md',
  className,
  children,
  type = 'button',
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md';
}) {
  const variants = {
    primary: 'bg-accent text-slate-950 font-semibold hover:bg-sky-300',
    secondary: 'bg-surface border border-border text-ink hover:bg-slate-800',
    danger: 'bg-critical/15 border border-critical/50 text-critical hover:bg-critical/25',
    ghost: 'text-muted hover:text-ink hover:bg-surface',
  };
  return (
    <button
      type={type}
      {...rest}
      className={cn(
        'inline-flex items-center justify-center gap-1.5 rounded-lg transition-colors disabled:cursor-not-allowed disabled:opacity-50',
        size === 'sm' ? 'px-2.5 py-1.5 text-xs' : 'px-3.5 py-2 text-sm',
        variants[variant],
        className,
      )}
    >
      {children}
    </button>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-lg bg-surface/80', className)} aria-hidden="true" />;
}

export function PageSkeleton() {
  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Skeleton className="h-24" />
        <Skeleton className="h-24" />
        <Skeleton className="h-24" />
        <Skeleton className="h-24" />
      </div>
      <Skeleton className="h-72" />
      <Skeleton className="h-64" />
    </div>
  );
}

export function EmptyState({ title, description, action }: { title: string; description: string; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-card/50 p-10 text-center">
      <Info className="mb-2 h-8 w-8 text-muted" />
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-muted">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-start justify-between gap-4 rounded-xl border border-critical/40 bg-critical/10 p-4 text-sm text-critical">
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" />
        <div>
          <p className="font-semibold">Operation failed</p>
          <p className="text-xs text-ink/90">{message}</p>
        </div>
      </div>
      {onRetry && (
        <Button size="sm" variant="danger" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  danger = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm" role="dialog" aria-modal="true">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 shadow-2xl">
        <div className="flex items-start gap-3">
          {danger ? <ShieldAlert className="h-5 w-5 shrink-0 text-critical" /> : <CheckCircle2 className="h-5 w-5 shrink-0 text-accent" />}
          <div>
            <h3 className="text-sm font-semibold text-ink">{title}</h3>
            <p className="mt-1 text-xs text-muted">{description}</p>
          </div>
        </div>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" size="sm" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant={danger ? 'danger' : 'primary'} size="sm" onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function Drawer({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-xl flex-col border-l border-border bg-sidebar shadow-2xl">
        <div className="flex items-center justify-between border-b border-border px-5 py-4">
          <h3 className="text-sm font-semibold text-ink">{title}</h3>
          <button type="button" onClick={onClose} aria-label="Close drawer" className="rounded-lg p-1 text-muted hover:bg-surface hover:text-ink">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}
