import type { SecurityTarget } from '../types';
import { normalizeTargetValue, validateTarget } from '../utils/detector';
import { nowIso, uid } from './format';

export interface ParsedTarget {
  raw: string;
  value: string;
  type: SecurityTarget['type'];
  valid: boolean;
  message?: string;
}

/** Parse one entry per line/comma; refangs, normalizes and validates each. */
export function parseTargets(input: string): ParsedTarget[] {
  const seen = new Set<string>();
  return input
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((raw) => {
      const { normalized, type } = normalizeTargetValue(raw);
      const v = validateTarget(normalized, type);
      const looksValid = type !== 'hostname' || /^[a-z0-9-]{2,63}$/i.test(normalized);
      return {
        raw,
        value: normalized,
        type,
        valid: v.isValid && looksValid,
        message: v.message ?? (looksValid ? undefined : "Doesn't look like an IP, CIDR, domain or URL."),
      };
    })
    .filter((p) => {
      const k = p.value.toLowerCase();
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
}

export function makeTarget(
  p: { value: string; type: SecurityTarget['type'] },
  opts: Partial<SecurityTarget> = {},
): SecurityTarget {
  const now = nowIso();
  return {
    id: uid('tgt'),
    value: p.value,
    type: p.type,
    label: opts.label || p.value,
    environment: 'external_threat',
    priority: 'medium',
    threatScore: 0,
    verdict: 'unknown',
    status: 'QUEUED',
    owner: 'You',
    firstSeen: now,
    riskLevel: 'UNKNOWN',
    confidence: 0,
    openPorts: [],
    tags: [],
    addedBy: 'You',
    addedAt: now,
    lastScannedAt: now,
    ...opts,
  };
}
