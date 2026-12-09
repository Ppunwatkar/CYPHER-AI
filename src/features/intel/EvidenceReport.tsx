import React from 'react';
import { motion } from 'motion/react';
import {
  Briefcase,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleSlash,
  Download,
  FlaskConical,
  Plus,
  ShieldPlus,
} from 'lucide-react';
import type { EvidenceItem, InvestigationResult, IOCItem } from '../../types';
import { Button, Indicator, SeverityBadge, Tag } from '../../ui/primitives';
import { ScoreDial } from '../../ui/overlays';
import { downloadFile, levelToSeverity, relTime, sevColor } from '../../lib/format';
import { cn } from '../../lib/cn';
import { useStore } from '../../state/store';
import { makeTarget } from '../../lib/targets';
import { normalizeTargetValue } from '../../utils/detector';
import { navigate } from '../../app/router';

const verdictCopy: Record<InvestigationResult['verdict'], string> = {
  malicious: 'Likely malicious',
  suspicious: 'Suspicious, needs a closer look',
  benign: 'No signs of abuse',
  unknown: 'Not enough evidence',
};

const signalColor: Record<EvidenceItem['signal'], string> = {
  malicious: 'var(--sev-high)',
  suspicious: 'var(--sev-medium)',
  neutral: 'var(--ink-3)',
  benign: 'var(--safe)',
};

function StatusIcon({ e }: { e: EvidenceItem }) {
  if (e.status === 'not_configured') return <CircleDashed className="size-4 text-ink-3" />;
  if (e.status === 'unavailable') return <CircleSlash className="size-4 text-ink-3" />;
  if (e.status === 'simulated') return <FlaskConical className="size-4 text-medium" />;
  if (e.signal === 'malicious' || e.signal === 'suspicious')
    return <CircleAlert className="size-4" style={{ color: signalColor[e.signal] }} />;
  return <CircleCheck className="size-4 text-safe" />;
}

export function EvidenceList({ evidence }: { evidence: EvidenceItem[] }) {
  return (
    <motion.ul
      className="divide-y divide-line"
      initial="hidden"
      animate="show"
      variants={{ hidden: {}, show: { transition: { staggerChildren: 0.06 } } }}
    >
      {evidence.map((e) => (
        <motion.li
          key={e.source}
          variants={{ hidden: { opacity: 0, x: -6 }, show: { opacity: 1, x: 0 } }}
          className="flex gap-3 py-3"
        >
          <div className="pt-0.5">
            <StatusIcon e={e} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-ink">{e.source}</span>
              {e.status === 'simulated' && <Tag>sample data</Tag>}
              {e.status === 'not_configured' && <Tag>not connected</Tag>}
              {e.status === 'unavailable' && <Tag>unreachable</Tag>}
              {e.latency_ms != null && (e.status === 'ok' || e.status === 'unavailable') && <span className="text-xs text-ink-3">{e.latency_ms} ms</span>}
            </div>
            <p className={cn('mt-0.5 text-[13.5px]', e.status === 'ok' || e.status === 'simulated' ? 'text-ink-2' : 'text-ink-3')}>
              {e.summary}
            </p>
          </div>
          {e.weight > 0 && (
            <span className="shrink-0 self-center text-xs font-semibold tabular-nums" style={{ color: signalColor[e.signal] }}>
              +{e.weight}
            </span>
          )}
        </motion.li>
      ))}
    </motion.ul>
  );
}

export function EvidenceReport({
  result,
  compact = false,
  onAsk,
}: {
  result: InvestigationResult;
  compact?: boolean;
  onAsk?: (q: string) => void;
}) {
  const { saveIoc, addTargets, targets, createCase, toast } = useStore();
  const sev = levelToSeverity(result.threatLevel);
  const isTarget = targets.some((t) => t.value.toLowerCase() === result.target.toLowerCase());
  const canBeTarget = ['ipv4', 'ipv6', 'domain', 'hostname', 'url'].includes(result.type);

  const saveIndicator = () => {
    saveIoc({
      value: result.target,
      type: (['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5', 'cve'].includes(result.type)
        ? result.type
        : 'sha256') as IOCItem['type'],
      severity: sev,
      confidence: result.confidence,
      threatType: verdictCopy[result.verdict],
      source: result.mode === 'live' ? 'Cipher connectors' : 'Sample data',
      status: result.verdict === 'malicious' ? 'active' : 'investigating',
      tags: result.evidence.filter((e) => e.signal === 'malicious' || e.signal === 'suspicious').map((e) => e.source),
      notes: result.riskFactors.join('\n'),
    });
    toast(`Saved ${result.target} to indicators`, 'success', { label: 'Open', run: () => navigate('indicators') });
  };

  const openCase = () => {
    const c = createCase({
      title: `Investigate ${result.target}`,
      severity: sev,
      summary: `${verdictCopy[result.verdict]}. Risk score ${result.score}/100 from ${result.sourcesAnswered} sources.`,
      iocs: [result.target],
      blastRadiusScore: result.score,
      timeline: [
        ...result.evidence
          .filter((e) => e.status === 'ok' || e.status === 'simulated')
          .map((e) => ({ time: result.finishedAt, event: `${e.source}: ${e.summary}`, source: e.source })),
      ],
    });
    toast(`Opened ${c.caseNumber}`, 'success', { label: 'View case', run: () => navigate('cases', c.id) });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-5">
        <ScoreDial score={result.score} size={compact ? 96 : 116} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {result.verdict === 'unknown' ? <Tag>no verdict</Tag> : <SeverityBadge severity={sev} label={result.threatLevel.toLowerCase()} />}
            {result.mode === 'simulated' ? (
              <Tag>sample data · backend offline</Tag>
            ) : (
              <Tag tone="safe">live connectors</Tag>
            )}
          </div>
          <p className="mt-2 font-display text-xl font-[650]" style={{ color: result.verdict === 'unknown' ? 'var(--ink-2)' : sevColor[sev] }}>
            {verdictCopy[result.verdict]}
          </p>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-ink-3">
            <Indicator value={result.target} />
            <span>{result.type.toUpperCase()}</span>
            <span>{result.confidence}% confidence</span>
            <span>{result.sourcesAnswered} sources answered</span>
            <span>{relTime(result.finishedAt)}</span>
          </div>
        </div>
      </div>

      {result.sourcesAnswered === 0 && result.mode === 'live' && (
        <div className="rounded-xl border border-line bg-sunken px-4 py-3 text-[13.5px] text-ink-2">
          No source answered. The backend could not reach the public lookups (check its internet access or proxy), and no API keys are set.
          Add <code className="font-mono text-[12.5px]">ABUSEIPDB_API_KEY</code> or <code className="font-mono text-[12.5px]">VIRUSTOTAL_API_KEY</code> to
          backend/.env for richer results.
        </div>
      )}

      {result.riskFactors.length > 0 && (
        <div className="rounded-xl border border-line bg-sunken px-4 py-3">
          <p className="mb-1.5 text-[13px] font-semibold text-ink">Why this score</p>
          <ul className="space-y-1 text-[13.5px] text-ink-2">
            {result.riskFactors.map((r) => (
              <li key={r} className="flex gap-2">
                <span className="mt-2 size-1.5 shrink-0 rounded-full" style={{ background: sevColor[sev] }} />
                {r}
              </li>
            ))}
          </ul>
        </div>
      )}

      <EvidenceList evidence={result.evidence} />

      <div className="flex flex-wrap gap-2 pt-1">
        <Button size="sm" variant="primary" icon={<ShieldPlus className="size-4" />} onClick={saveIndicator}>
          Save indicator
        </Button>
        {canBeTarget && !isTarget && (
          <Button
            size="sm"
            icon={<Plus className="size-4" />}
            onClick={() => {
              const n = normalizeTargetValue(result.target);
              addTargets([
                makeTarget({ value: n.normalized, type: n.type }, {
                  threatScore: result.score,
                  verdict: result.verdict,
                  riskLevel: result.threatLevel,
                  confidence: result.confidence,
                  status: 'INVESTIGATED',
                  priority: sev,
                }),
              ]);
              toast(`Added ${result.target} to targets`);
            }}
          >
            Add to targets
          </Button>
        )}
        <Button size="sm" icon={<Briefcase className="size-4" />} onClick={openCase}>
          Open a case
        </Button>
        {onAsk && (
          <Button size="sm" variant="ghost" onClick={() => onAsk(`Given this evidence, what should I do next about ${result.target}?`)}>
            Ask what to do next
          </Button>
        )}
        <Button
          size="sm"
          variant="ghost"
          icon={<Download className="size-4" />}
          onClick={() => downloadFile(`cipher-${result.target.replace(/[^a-z0-9.-]/gi, '_')}.json`, JSON.stringify(result, null, 2))}
        >
          Export JSON
        </Button>
      </div>
    </div>
  );
}

/** Animated checklist shown while connectors run. */
export function InvestigationProgress({ target }: { target: string }) {
  const steps = ['Normalising the indicator', 'Resolving ownership and DNS', 'Checking exposure and reputation', 'Scoring the evidence'];
  return (
    <div className="space-y-3">
      <div className="relative h-1 overflow-hidden rounded-full bg-line">
        <div className="thermal absolute inset-y-0 w-1/4 rounded-full" style={{ animation: 'sweep 1.4s ease-in-out infinite' }} />
      </div>
      <ul className="space-y-2">
        {steps.map((s, i) => (
          <motion.li
            key={s}
            className="flex items-center gap-2.5 text-[13.5px] text-ink-2"
            initial={{ opacity: 0.25 }}
            animate={{ opacity: [0.25, 1, 1] }}
            transition={{ delay: i * 0.45, duration: 0.6 }}
          >
            <motion.span
              className="size-2 rounded-full bg-accent"
              initial={{ scale: 0.4, opacity: 0.4 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: i * 0.45 }}
            />
            {s}
            {i === 0 && <span className="font-mono text-xs text-ink-3">{target}</span>}
          </motion.li>
        ))}
      </ul>
    </div>
  );
}
