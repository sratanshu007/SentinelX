'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { UserPlus } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, ErrorState, PageSkeleton, StatusBadge } from '@/components/ui';

export default function AdministrationPage() {
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [roleName, setRoleName] = useState<'security_analyst' | 'soc_manager' | 'org_admin' | 'readonly_auditor'>('security_analyst');
  const [msg, setMsg] = useState<string | null>(null);

  const { data: usersData, isLoading, error, refetch } = useQuery({
    queryKey: ['admin-users'],
    queryFn: () => apiFetch<{ items: { id: string; email: string; full_name: string; role: string; is_active: boolean; mfa_enabled: boolean; locked: boolean }[] }>('/admin/users'),
  });

  const createUser = async () => {
    try {
      await apiFetch('/admin/users', {
        method: 'POST',
        body: JSON.stringify({ email, full_name: fullName, password, role_name: roleName }),
      });
      setMsg(`Created user ${email}`);
      setEmail('');
      setFullName('');
      setPassword('');
      void refetch();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Unable to create user');
    }
  };

  const toggleMfa = async (id: string, mfa_enabled: boolean) => {
    await apiFetch(`/admin/users/${id}`, { method: 'PATCH', body: JSON.stringify({ mfa_enabled: !mfa_enabled }) });
    void refetch();
  };

  if (isLoading) return <PageSkeleton />;
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Admin view requires users:read permission'} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">User, RBAC & Tenant Administration</h1>
        <p className="text-xs text-muted">Role-based access enforced strictly on backend endpoints with tenant isolation</p>
      </div>
      {msg && <div className="rounded-lg border border-accent/40 bg-accent/10 px-3 py-2 text-xs text-accent">{msg}</div>}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Organization Users" className="lg:col-span-2">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="pb-2 pr-3">Name</th>
                  <th className="pb-2 pr-3">Email</th>
                  <th className="pb-2 pr-3">Role</th>
                  <th className="pb-2 pr-3">MFA</th>
                  <th className="pb-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {(usersData?.items || []).map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 pr-3 font-medium text-ink">{u.full_name}</td>
                    <td className="py-2.5 pr-3 font-mono text-muted">{u.email}</td>
                    <td className="py-2.5 pr-3 capitalize text-accent">{u.role.replace(/_/g, ' ')}</td>
                    <td className="py-2.5 pr-3">
                      <button type="button" onClick={() => void toggleMfa(u.id, u.mfa_enabled)} className="text-xs underline">
                        {u.mfa_enabled ? 'Enabled' : 'Enable MFA'}
                      </button>
                    </td>
                    <td className="py-2.5"><StatusBadge status={u.locked ? 'failed' : u.is_active ? 'configured' : 'disabled'} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="Provision SOC User">
          <div className="space-y-3 text-xs">
            <input value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Full Name" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="user@sentinelx.local" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Strong password (10+ chars)" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <select value={roleName} onChange={(e) => setRoleName(e.target.value as typeof roleName)} className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink">
              <option value="security_analyst">Security Analyst</option>
              <option value="soc_manager">SOC Manager</option>
              <option value="org_admin">Organization Admin</option>
              <option value="readonly_auditor">Read-only Auditor</option>
            </select>
            <Button variant="primary" size="sm" onClick={() => void createUser()}><UserPlus className="h-3.5 w-3.5" /> Create User</Button>
          </div>
        </Card>
      </div>
    </div>
  );
}
