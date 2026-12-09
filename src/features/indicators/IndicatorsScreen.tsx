import React, { useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { ChevronDown, Download, Fingerprint, Plus, Search, Telescope, Trash2 } from 'lucide-react';
import { useStore } from '../../state/store';
import { navigate, useRoute } from '../../app/router';
import { Button, EmptyState, Indicator, Input, PageHeader, Panel, Segmented, SeverityBadge, Tag, Textarea } from '../../ui/primitives';
import { Dialog } from '../../ui/overlays';
import { downloadFile, relTime } from '../../lib/format';
import { cn } from '../../lib/cn';
import { extractIndicators } from '../../utils/detector';
import type { IOCItem } from '../../types';

type StatusFilter = 'all' | IOCItem['status'];

const statusCopy: Record<IOCItem['status'], string> = {
  active: 'Active threat',
  investigating: 'Investigating',
  blocked: 'Blocked',
  mitigated: 'Resolved',
};

export function IndicatorsScreen() {
  const { iocs, loadSamples } = useStore();
  const { param } = useRoute();
  const [q, setQ] = useState('');
  const [status, setStatus] = useState<StatusFilter>('all');
  const [open, setOpen] = useState<string | null>(param ?? null);
  const [adding, setAdding] = useState(false);
  const [exporting, setExporting] = useState(false);

  const list = useMemo(() => {
    const n = q.trim().toLowerCase();
    const rank = { critical: 0, high: 1, medium: 2, low: 3 };
    return iocs
      .filter((i) => (status === 'all' || i.status === status) && (!n || [i.value, i.threatType, i.threatActor, ...i.tags].some((s) => s?.toLowerCase().includes(n))))
      .sort((a, b) => rank[a.severity] - rank[b.severity] || b.confidence - a.confidence);
  }, [iocs, q, status]);

  const count = (s: IOCItem['status']) => iocs.filter((i) => i.status === s).length;

  return (
    <div className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8">
      <PageHeader
        title="Indicators"
        description="Every IP, domain, hash and CVE you've flagged, with its status. Export them straight into your firewall or SIEM."
        actions={
          <>
            {iocs.length > 0 && (
              <Button variant="ghost" icon={<Download className="size-4" />} onClick={() => setExporting(true)}>
                Export
              </Button>
            )}
            <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setAdding(true)}>
              Add indicators
            </Button>
          </>
        }
      />

      {iocs.length === 0 ? (
        <EmptyState
          icon={<Fingerprint className="size-6" />}
          title="No indicators saved"
          body="Paste a threat report or alert and the indicators are pulled out for you. You can also save them from any investigation."
          actions={
            <>
              <Button variant="primary" onClick={() => setAdding(true)}>Add indicators</Button>
              <Button variant="ghost" onClick={loadSamples}>Load samples</Button>
            </>
          }
        />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <Segmented
              id="ioc-status"
              value={status}
              onChange={setStatus}
              options={[
                { value: 'all', label: 'All', count: iocs.length },
                { value: 'active', label: 'Active', count: count('active') },
                { value: 'investigating', label: 'Investigating', count: count('investigating') },
                { value: 'blocked', label: 'Blocked', count: count('blocked') },
                { value: 'mitigated', label: 'Resolved', count: count('mitigated') },
              ]}
            />
            <div className="relative ml-auto w-full sm:w-72">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-3" />
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by value, actor or tag" className="pl-9" aria-label="Filter indicators" />
            </div>
          </div>

          <Panel className="overflow-hidden">
            <ul>
              {list.map((i) => (
                <IocRow key={i.id} ioc={i} open={open === i.id} onToggle={() => setOpen(open === i.id ? null : i.id)} />
              ))}
            </ul>
            {list.length === 0 && <p className="px-5 py-10 text-center text-sm text-ink-3">Nothing matches that filter.</p>}
          </Panel>
        </>
      )}

      <AddIndicatorsDialog open={adding} onClose={() => setAdding(false)} />
      <ExportDialog open={exporting} onClose={() => setExporting(false)} items={list.length ? list : iocs} />
    </div>
  );
}

function IocRow({ ioc, open, onToggle }: { ioc: IOCItem; open: boolean; onToggle: () => void }) {
  const { updateIoc, removeIoc, toast } = useStore();
  return (
    <li className="border-b border-line last:border-0">
      <button onClick={onToggle} aria-expanded={open} className="flex w-full items-center gap-3 px-5 py-3 text-left transition-colors hover:bg-hover">
        <SeverityBadge severity={ioc.severity} />
        <span className="min-w-0 flex-1">
          <span className="block truncate font-mono text-[13.5px] text-ink">{ioc.value}</span>
          <span className="block truncate text-xs text-ink-3">
            {ioc.type.toUpperCase()} · {ioc.threatType}
            {ioc.threatActor ? ` · ${ioc.threatActor}` : ''}
          </span>
        </span>
        <span className="hidden w-28 text-[13px] text-ink-2 sm:block">{statusCopy[ioc.status]}</span>
        <span className="hidden w-20 text-right text-[13px] text-ink-3 md:block">{ioc.confidence}%</span>
        <span className="hidden w-24 text-right text-xs text-ink-3 md:block">{relTime(ioc.lastSeen)}</span>
        <motion.span animate={{ rotate: open ? 180 : 0 }}>
          <ChevronDown className="size-4 text-ink-3" />
        </motion.span>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ type: 'spring', stiffness: 400, damping: 40 }}
            className="overflow-hidden"
          >
            <div className="grid gap-5 bg-sunken px-5 py-4 md:grid-cols-[minmax(0,1fr)_260px]">
              <div className="space-y-3 text-[13.5px]">
                <Indicator value={ioc.value} />
                <p className="text-ink-2">
                  Source: {ioc.source}. First seen {relTime(ioc.firstSeen)}.
                  {ioc.country ? ` Located in ${[ioc.city, ioc.country].filter(Boolean).join(', ')}.` : ''}
                  {ioc.asn ? ` Network ${ioc.asn}.` : ''}
                </p>
                {ioc.notes && <p className="whitespace-pre-line text-ink-3">{ioc.notes}</p>}
                {ioc.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {ioc.tags.map((t) => (
                      <Tag key={t}>{t}</Tag>
                    ))}
                  </div>
                )}
              </div>
              <div className="space-y-3">
                <label className="block">
                  <span className="mb-1 block text-xs text-ink-3">Status</span>
                  <select
                    value={ioc.status}
                    onChange={(e) => {
                      updateIoc(ioc.id, { status: e.target.value as IOCItem['status'] });
                      toast(`Marked ${ioc.value} as ${statusCopy[e.target.value as IOCItem['status']].toLowerCase()}`);
                    }}
                    className="h-9 w-full rounded-control border border-line bg-raised px-2.5 text-sm outline-none focus:border-accent"
                  >
                    {Object.entries(statusCopy).map(([v, l]) => (
                      <option key={v} value={v}>{l}</option>
                    ))}
                  </select>
                </label>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" icon={<Telescope className="size-4" />} onClick={() => navigate('lookup', ioc.value)}>
                    Look up
                  </Button>
                  <Button size="sm" variant="ghost" icon={<Trash2 className="size-4" />} onClick={() => removeIoc(ioc.id)}>
                    Remove
                  </Button>
                </div>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </li>
  );
}

function AddIndicatorsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { saveIoc, toast } = useStore();
  const [text, setText] = useState('');
  const [severity, setSeverity] = useState<IOCItem['severity']>('high');
  const [context, setContext] = useState('');
  const found = useMemo(() => extractIndicators(text).filter((f) => f.type !== 'email'), [text]);

  const save = () => {
    found.forEach((f) =>
      saveIoc({
        value: f.value,
        type: f.type as IOCItem['type'],
        severity,
        threatType: context.trim() || 'Unclassified',
        source: 'Manual entry',
        status: 'active',
        confidence: 70,
      }),
    );
    toast(`Saved ${found.length} indicator${found.length > 1 ? 's' : ''}`);
    setText('');
    setContext('');
    onClose();
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Add indicators"
      description="Paste anything: a threat report, an alert, a list. Indicators are pulled out automatically."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!found.length} onClick={save}>
            {found.length ? `Save ${found.length}` : 'Save'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Textarea rows={6} value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste text here" className="font-mono text-[13px]" aria-label="Text containing indicators" />
        <p className="text-[13px] text-ink-3">
          {found.length ? `Found ${found.length}: ${found.slice(0, 4).map((f) => f.value).join(', ')}${found.length > 4 ? '…' : ''}` : 'No indicators found yet.'}
        </p>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block">
            <span className="mb-1.5 block text-[13px] font-medium text-ink-2">Severity</span>
            <select value={severity} onChange={(e) => setSeverity(e.target.value as IOCItem['severity'])} className="h-10 w-full rounded-control border border-line bg-sunken px-3 text-sm outline-none focus:border-accent">
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>
          <label className="block">
            <span className="mb-1.5 block text-[13px] font-medium text-ink-2">What is it?</span>
            <Input value={context} onChange={(e) => setContext(e.target.value)} placeholder="e.g. Cobalt Strike C2" />
          </label>
        </div>
      </div>
    </Dialog>
  );
}

function ExportDialog({ open, onClose, items }: { open: boolean; onClose: () => void; items: IOCItem[] }) {
  const { log } = useStore();
  const formats = [
    {
      id: 'stix',
      title: 'STIX 2.1 bundle',
      body: 'For threat-intel platforms like MISP and OpenCTI.',
      run: () => downloadFile('cipher-indicators.stix.json', JSON.stringify(toStix(items), null, 2)),
    },
    {
      id: 'csv',
      title: 'CSV',
      body: 'For spreadsheets and most SIEM lookups.',
      run: () => {
        const cols: (keyof IOCItem)[] = ['value', 'type', 'severity', 'status', 'confidence', 'threatType', 'source', 'firstSeen', 'lastSeen'];
        const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
        downloadFile('cipher-indicators.csv', [cols.join(','), ...items.map((i) => cols.map((c) => esc(i[c])).join(','))].join('\n'), 'text/csv');
      },
    },
    {
      id: 'txt',
      title: 'Blocklist (.txt)',
      body: 'One active IP or domain per line, for firewall external dynamic lists.',
      run: () =>
        downloadFile(
          'cipher-blocklist.txt',
          items.filter((i) => ['ipv4', 'ipv6', 'domain'].includes(i.type) && i.status !== 'mitigated').map((i) => i.value).join('\n'),
          'text/plain',
        ),
    },
  ];
  return (
    <Dialog open={open} onClose={onClose} title={`Export ${items.length} indicators`} size="sm">
      <ul className="space-y-2">
        {formats.map((f) => (
          <li key={f.id}>
            <button
              onClick={() => {
                f.run();
                log('REPORT_GENERATED', `Exported ${items.length} indicators as ${f.title}`);
                onClose();
              }}
              className={cn('flex w-full items-start gap-3 rounded-xl border border-line px-4 py-3 text-left transition-colors hover:border-accent hover:bg-hover')}
            >
              <Download className="mt-0.5 size-4 text-accent" />
              <span>
                <span className="block text-sm font-semibold text-ink">{f.title}</span>
                <span className="text-[13px] text-ink-3">{f.body}</span>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </Dialog>
  );
}

function toStix(items: IOCItem[]) {
  const pattern = (i: IOCItem) => {
    const v = i.value.replace(/'/g, "\\'");
    switch (i.type) {
      case 'ipv4': return `[ipv4-addr:value = '${v}']`;
      case 'ipv6': return `[ipv6-addr:value = '${v}']`;
      case 'domain': return `[domain-name:value = '${v}']`;
      case 'url': return `[url:value = '${v}']`;
      case 'sha256': return `[file:hashes.'SHA-256' = '${v}']`;
      case 'md5': return `[file:hashes.MD5 = '${v}']`;
      default: return null;
    }
  };
  const now = new Date().toISOString();
  const objects = items
    .map((i) => {
      const p = pattern(i);
      if (!p) return null;
      return {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: i.value,
        description: i.threatType,
        indicator_types: [i.status === 'mitigated' ? 'benign' : 'malicious-activity'],
        pattern: p,
        pattern_type: 'stix',
        valid_from: i.firstSeen && !Number.isNaN(Date.parse(i.firstSeen)) ? new Date(i.firstSeen).toISOString() : now,
        confidence: i.confidence,
        labels: [i.severity, ...i.tags],
      };
    })
    .filter(Boolean);
  return { type: 'bundle', id: `bundle--${crypto.randomUUID()}`, objects };
}
