import { api, ApiError } from './api';
import { generateEvidenceForTarget } from '../utils/detector';
import type { InvestigationResult, SecurityTarget } from '../types';

type Raw = Omit<InvestigationResult, 'mode' | 'finishedAt'>;

/**
 * Runs an investigation through the backend's real connectors.
 * When the backend is offline, returns clearly-labelled sample data so the
 * workflow can still be explored.
 */
export async function investigateTarget(target: string, online: boolean): Promise<InvestigationResult> {
  if (online) {
    try {
      const r = await api<Raw>('/intel/investigate', { method: 'POST', body: { target } });
      return { ...r, mode: 'live', finishedAt: new Date().toISOString() };
    } catch (e) {
      if (e instanceof ApiError && e.status !== 0) throw e; // a real validation error — surface it
    }
  }
  return simulate(target);
}

function simulate(target: string): InvestigationResult {
  const { evidence, verdict } = generateEvidenceForTarget(target, 'ipv4' as SecurityTarget['type']);
  const bad = verdict.threatLevel === 'CRITICAL';
  const score = bad ? 88 : 12;
  return {
    target,
    type: guessType(target),
    score,
    threatLevel: verdict.threatLevel,
    verdict: bad ? 'malicious' : 'benign',
    confidence: verdict.confidence,
    sourcesAnswered: evidence.length,
    riskFactors: verdict.riskFactors,
    evidence: evidence.map((e) => ({
      source: e.source,
      status: 'simulated' as const,
      summary: e.result,
      signal: bad ? (e.source === 'RAG' ? 'suspicious' : 'malicious') : 'benign',
      weight: bad ? 18 : 0,
      details: e.details ? { note: e.details } : undefined,
      latency_ms: null,
    })),
    mode: 'simulated',
    finishedAt: new Date().toISOString(),
  };
}

export function guessType(v: string): string {
  if (/^cve-\d{4}-\d{4,}$/i.test(v)) return 'cve';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(v)) return 'cidr';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return 'ipv4';
  if (v.includes(':') && /^[0-9a-f:]+$/i.test(v)) return 'ipv6';
  return 'domain';
}
