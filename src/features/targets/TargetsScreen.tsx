import React, { useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Crosshair, Download, Plus, Search, Trash2, Telescope } from 'lucide-react';
import { useStore } from '../../state/store';
import { navigate, useRoute } from '../../app/router';
import { Button, EmptyState, Input, PageHeader, Panel, Segmented, SeverityBadge, Tag, Textarea } from '../../ui/primitives';
import { Dialog, HeatBar } from '../../ui/overlays';
import { downloadFile, relTime, scoreToSeverity, sevColor } from '../../lib/format';
import { cn } from '../../lib/cn';
import { AddTargetsDialog } from './AddTargetsDialog';
import { EvidenceList } from '../intel/EvidenceReport';
import type { SecurityTarget } from '../../types';

type Filter = 'all' | 'malicious' | 'suspicious' | 'clean' | 'unscanned';
type Sort = 'score' | 'recent' | 'name';

const envLabel: Record<SecurityTarget['environment'], string> = {
  external_threat: 'External',
  production: 'Production',
  staging: 'Staging',
  dmz: 'DMZ',
  internal_mesh: 'Internal',
};

export function TargetsScreen() {
  const { targets, activeTarget, setActiveTarget, removeTarget, loadSamples, toast } = useStore();
  const route = useRoute();
  const [adding, setAdding] = useState(false);
  const [q, setQ] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [sort, setSort] = useState<Sort>('score');

  useEffect(() => {
    if (route.query.get('add')) {
      setAdding(true);
      history.replaceState(null, '', '#/targets');
    }
  }, [route.query]);

  const selected = route.param ? targets.find((t) => t.id === route.param) ?? null : null;

  const counts = useMemo(
    () => ({
      all: targets.length,
      malicious: targets.filter((t) => t.verdict === 'malicious').length,
      suspicious: targets.filter((t) => t.verdict === 'suspicious').length,
      clean: targets.filter((t) => t.verdict === 'benign').length,
      unscanned: targets.filter((t) => t.verdict === 'unknown' || t.verdict === 'under_scan').length,
    }),
    [targets],
  );

  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return targets
      .filter((t) => {
        if (filter === 'malicious' && t.verdict !== 'malicious') return false;
        if (filter === 'suspicious' && t.verdict !== 'suspicious') return false;
        if (filter === 'clean' && t.verdict !== 'benign') return false;
        if (filter === 'unscanned' && !(t.verdict === 'unknown' || t.verdict === 'under_scan')) return false;
        if (!needle) return true;
        return [t.value, t.label, ...(t.tags || [])].some((s) => s?.toLowerCase().includes(needle));
      })
      .sort((a, b) =>
        sort === 'score'
          ? b.threatScore - a.threatScore
          : sort === 'name'
            ? a.value.localeCompare(b.value)
            : (b.addedAt || '').localeCompare(a.addedAt || ''),
      );
  }, [targets, q, filter, sort]);

  return (
    <div className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8">
      <PageHeader
        title="Targets"
        description="The IPs, ranges and domains you're watching. Pick one as your scope and the copilot will keep it in context."
        actions={
          <>
            {targets.length > 0 && (
              <Button
                variant="ghost"
                icon={<Download className="size-4" />}
                onClick={() => downloadFile('cipher-targets.csv', toCsv(targets), 'text/csv')}
              >
                Export CSV
              </Button>
            )}
            <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setAdding(true)}>
              Add targets
            </Button>
          </>
        }
      />

      {targets.length === 0 ? (
        <EmptyState
          icon={<Crosshair className="size-6" />}
          title="No targets yet"
          body="Add the external addresses you're tracking or the assets you protect. You can paste a whole list at once."
          actions={
            <>
              <Button variant="primary" onClick={() => setAdding(true)}>Add targets</Button>
              <Button variant="ghost" onClick={loadSamples}>Load samples</Button>
            </>
          }
        />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <Segmented
              id="tgt-filter"
              value={filter}
              onChange={setFilter}
              options={[
                { value: 'all', label: 'All', count: counts.all },
                { value: 'malicious', label: 'Malicious', count: counts.malicious },
                { value: 'suspicious', label: 'Suspicious', count: counts.suspicious },
                { value: 'clean', label: 'Clean', count: counts.clean },
                { value: 'unscanned', label: 'Not scanned', count: counts.unscanned },
              ]}
            />
            <div className="relative ml-auto w-full sm:w-64">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-3" />
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by value, name or tag" className="pl-9" aria-label="Filter targets" />
            </div>
            <select
              aria-label="Sort targets"
              value={sort}
              onChange={(e) => setSort(e.target.value as Sort)}
              className="h-10 rounded-control border border-line bg-sunken px-3 text-sm text-ink-2 outline-none focus:border-accent"
            >
              <option value="score">Highest risk first</option>
              <option value="recent">Recently added</option>
              <option value="name">A to Z</option>
            </select>
          </div>

          <Panel className="overflow-hidden">
            <div className="hidden grid-cols-[minmax(0,2fr)_110px_minmax(0,1fr)_120px_96px] gap-4 border-b border-line px-5 py-2.5 text-xs font-medium text-ink-3 md:grid">
              <span>Target</span>
              <span>Where</span>
              <span>Risk</span>
              <span>Last checked</span>
              <span className="text-right">Scope</span>
            </div>
            <motion.ul layout>
              <AnimatePresence initial={false}>
                {list.map((t, i) => {
                  const sev = scoreToSeverity(t.threatScore);
                  const isActive = activeTarget?.id === t.id;
                  return (
                    <motion.li
                      layout
                      key={t.id}
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0, transition: { delay: Math.min(i, 12) * 0.025 } }}
                      exit={{ opacity: 0, x: -20, transition: { duration: 0.18 } }}
                      className="border-b border-line last:border-0"
                    >
                      <div
                        role="button"
                        tabIndex={0}
                        onClick={() => navigate('targets', t.id)}
                        onKeyDown={(e) => e.key === 'Enter' && navigate('targets', t.id)}
                        className="grid cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-4 px-5 py-3 transition-colors hover:bg-hover md:grid-cols-[minmax(0,2fr)_110px_minmax(0,1fr)_120px_96px]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="truncate font-mono text-[13.5px] text-ink">{t.value}</span>
                            <span className="shrink-0 text-[11px] text-ink-3">{t.type.toUpperCase()}</span>
                          </div>
                          {t.label && t.label !== t.value && <p className="truncate text-[13px] text-ink-3">{t.label}</p>}
                        </div>
                        <span className="hidden text-[13px] text-ink-2 md:block">{envLabel[t.environment] ?? t.environment}</span>
                        <div className="hidden items-center gap-3 md:flex">
                          <span className="w-7 text-right font-display font-[750] tabular-nums" style={{ color: t.verdict === 'unknown' ? 'var(--ink-3)' : sevColor[sev] }}>
                            {t.verdict === 'unknown' ? '–' : t.threatScore}
                          </span>
                          <HeatBar value={t.verdict === 'unknown' ? 0 : t.threatScore} className="flex-1" />
                        </div>
                        <span className="hidden text-[13px] text-ink-3 md:block">{relTime(t.lastScannedAt)}</span>
                        <div className="flex justify-end">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setActiveTarget(isActive ? null : t.id);
                              if (!isActive) toast(`Copilot is now scoped to ${t.value}`, 'info');
                            }}
                            className={cn(
                              'flex h-8 items-center gap-1.5 rounded-chip px-3 text-xs font-medium transition-colors',
                              isActive ? 'bg-accent text-accent-ink' : 'border border-line text-ink-2 hover:border-accent hover:text-accent',
                            )}
                            aria-pressed={isActive}
                          >
                            <Crosshair className="size-3.5" />
                            {isActive ? 'In scope' : 'Scope'}
                          </button>
                        </div>
                      </div>
                    </motion.li>
                  );
                })}
              </AnimatePresence>
            </motion.ul>
            {list.length === 0 && <p className="px-5 py-10 text-center text-sm text-ink-3">No targets match that filter.</p>}
          </Panel>
        </>
      )}

      <AddTargetsDialog open={adding} onClose={() => setAdding(false)} />
      <TargetSheet target={selected} onClose={() => navigate('targets')} onRemove={removeTarget} />
    </div>
  );
}

function TargetSheet({
  target,
  onClose,
  onRemove,
}: {
  target: SecurityTarget | null;
  onClose: () => void;
  onRemove: (id: string) => Promise<void>;
}) {
  const { results, updateTarget, setActiveTarget, activeTarget, toast } = useStore();
  const [notes, setNotes] = useState('');
  const [confirm, setConfirm] = useState(false);
  useEffect(() => {
    setNotes(target?.notes ?? '');
    setConfirm(false);
  }, [target?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const result = target ? results[target.value.toLowerCase()] : undefined;

  return (
    <Dialog open={!!target} onClose={onClose} side title={target?.value ?? ''} description={target?.label !== target?.value ? target?.label : undefined}>
      {target && (
        <div className="space-y-6">
          <div className="flex flex-wrap gap-2">
            {target.verdict !== 'unknown' && <SeverityBadge severity={scoreToSeverity(target.threatScore)} label={`${target.verdict} · ${target.threatScore}`} />}
            <Tag>{target.type.toUpperCase()}</Tag>
            <Tag>{envLabel[target.environment]}</Tag>
            <Tag>{target.priority} priority</Tag>
            {target.tags.map((t) => (
              <Tag key={t} tone="accent">{t}</Tag>
            ))}
          </div>

          <div className="flex flex-wrap gap-2">
            <Button variant="primary" size="sm" icon={<Telescope className="size-4" />} onClick={() => navigate('lookup', target.value)}>
              {result ? 'Open latest lookup' : 'Investigate'}
            </Button>
            <Button
              size="sm"
              icon={<Crosshair className="size-4" />}
              onClick={() => {
                setActiveTarget(target.id);
                navigate('copilot');
              }}
            >
              {activeTarget?.id === target.id ? 'Ask the copilot' : 'Scope copilot to this'}
            </Button>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-[13.5px]">
            <Meta label="Added">{relTime(target.addedAt)}</Meta>
            <Meta label="Last checked">{relTime(target.lastScannedAt)}</Meta>
            <Meta label="Confidence">{target.confidence ? `${target.confidence}%` : '—'}</Meta>
            <Meta label="Owner">{target.owner || '—'}</Meta>
            {target.country && <Meta label="Location">{[target.city, target.country].filter(Boolean).join(', ')}</Meta>}
            {target.asn && <Meta label="Network">{target.asn}</Meta>}
            {target.openPorts.length > 0 && <Meta label="Open ports">{target.openPorts.join(', ')}</Meta>}
          </dl>

          {result && (
            <div>
              <h4 className="mb-1 text-sm font-semibold">Latest evidence</h4>
              <EvidenceList evidence={result.evidence} />
            </div>
          )}

          <div>
            <label className="mb-1.5 block text-sm font-semibold" htmlFor="target-notes">Notes</label>
            <Textarea id="target-notes" rows={4} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="What you know, who owns it, what to watch for" />
            {notes !== (target.notes ?? '') && (
              <Button
                className="mt-2"
                size="sm"
                onClick={() => {
                  updateTarget(target.id, { notes });
                  toast('Notes saved');
                }}
              >
                Save notes
              </Button>
            )}
          </div>

          <div className="border-t border-line pt-5">
            {confirm ? (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm text-ink-2">Remove {target.value}? Saved lookups stay.</span>
                <Button size="sm" variant="danger" onClick={async () => { await onRemove(target.id); onClose(); }}>
                  Remove target
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirm(false)}>Keep it</Button>
              </div>
            ) : (
              <Button size="sm" variant="ghost" icon={<Trash2 className="size-4" />} onClick={() => setConfirm(true)}>
                Remove target
              </Button>
            )}
          </div>
        </div>
      )}
    </Dialog>
  );
}

function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-ink-3">{label}</dt>
      <dd className="mt-0.5 text-ink">{children}</dd>
    </div>
  );
}

function toCsv(rows: SecurityTarget[]) {
  const cols = ['value', 'type', 'label', 'environment', 'priority', 'verdict', 'threatScore', 'confidence', 'addedAt', 'lastScannedAt'] as const;
  const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  return [cols.join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n');
}
