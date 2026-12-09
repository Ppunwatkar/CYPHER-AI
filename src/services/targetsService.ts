import { api } from './api';
import type { SecurityTarget } from '../types';

interface RawTarget {
  id: string;
  value: string;
  type: string;
  label: string;
  environment: string;
  priority: string;
  threatScore: number;
  verdict: string;
  riskLevel: string;
  confidence: number;
  status: string;
  asn?: string | null;
  country?: string | null;
  city?: string | null;
  openPorts: number[];
  tags: string[];
  notes?: string | null;
  owner?: string | null;
  addedAt: string;
  lastScannedAt?: string | null;
}

export function fromApi(t: RawTarget): SecurityTarget {
  return {
    id: t.id,
    value: t.value,
    type: t.type as SecurityTarget['type'],
    label: t.label,
    environment: t.environment as SecurityTarget['environment'],
    priority: t.priority as SecurityTarget['priority'],
    threatScore: t.threatScore,
    verdict: t.verdict as SecurityTarget['verdict'],
    riskLevel: t.riskLevel as SecurityTarget['riskLevel'],
    confidence: t.confidence,
    status: t.status as SecurityTarget['status'],
    asn: t.asn ?? undefined,
    country: t.country ?? undefined,
    city: t.city ?? undefined,
    openPorts: t.openPorts ?? [],
    tags: t.tags ?? [],
    notes: t.notes ?? undefined,
    owner: t.owner ?? 'You',
    addedBy: t.owner ?? 'You',
    addedAt: t.addedAt,
    firstSeen: t.addedAt,
    lastScannedAt: t.lastScannedAt ?? t.addedAt,
  };
}

export const targetsService = {
  async list(): Promise<SecurityTarget[]> {
    const r = await api<{ items: RawTarget[] }>('/targets?limit=200');
    return r.items.map(fromApi);
  },
  async create(t: Partial<SecurityTarget> & { value: string }): Promise<SecurityTarget> {
    const r = await api<RawTarget>('/targets', {
      method: 'POST',
      body: {
        value: t.value,
        type: t.type,
        label: t.label,
        environment: t.environment,
        priority: t.priority,
        threatScore: t.threatScore ?? 0,
        verdict: t.verdict === 'under_scan' ? 'unknown' : t.verdict,
        riskLevel: t.riskLevel,
        confidence: t.confidence ?? 0,
        status: t.status,
        tags: t.tags ?? [],
        notes: t.notes,
        openPorts: t.openPorts ?? [],
      },
    });
    return fromApi(r);
  },
  async update(id: string, patch: Partial<SecurityTarget>): Promise<SecurityTarget> {
    const r = await api<RawTarget>(`/targets/${id}`, {
      method: 'PATCH',
      body: {
        threatScore: patch.threatScore,
        verdict: patch.verdict,
        riskLevel: patch.riskLevel,
        confidence: patch.confidence,
        status: patch.status,
        tags: patch.tags,
        notes: patch.notes,
      },
    });
    return fromApi(r);
  },
  async remove(id: string): Promise<void> {
    await api(`/targets/${id}`, { method: 'DELETE' });
  },
};
