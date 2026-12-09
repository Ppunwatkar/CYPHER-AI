import React, { useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { ArrowLeft, Briefcase, FileText, Plus, Send } from 'lucide-react';
import { useStore } from '../../state/store';
import { navigate, useRoute } from '../../app/router';
import { Button, EmptyState, Field, Indicator, Input, PageHeader, Panel, Segmented, SeverityBadge, Tag, Textarea } from '../../ui/primitives';
import { Dialog } from '../../ui/overlays';
import { relTime, sevColor, type Severity } from '../../lib/format';
import { cn } from '../../lib/cn';
import type { InvestigationCase } from '../../types';

type Filter = 'open' | 'closed' | 'all';

const statusCopy: Record<InvestigationCase['status'], string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  closed: 'Closed',
};

export function CasesScreen() {
  const { cases, loadSamples } = useStore();
  const { param } = useRoute();
  const [filter, setFilter] = useState<Filter>('open');
  const [creating, setCreating] = useState(false);
  const selected = cases.find((c) => c.id === param) ?? null;

  const list = useMemo(
    () =>
      cases
        .filter((c) => filter === 'all' || (filter === 'closed' ? c.status === 'closed' : c.status !== 'closed'))
        .sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || '')),
    [cases, filter],
  );

  return (
    <div className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8">
      <PageHeader
        title="Cases"
        description="Group what you find into a case: the indicators, the timeline and what you did about it."
        actions={
          <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>
            New case
          </Button>
        }
      />

      {cases.length === 0 ? (
        <EmptyState
          icon={<Briefcase className="size-6" />}
          title="No cases yet"
          body="Open a case from any investigation result, or start one here when an alert needs follow-up."
          actions={
            <>
              <Button variant="primary" onClick={() => setCreating(true)}>New case</Button>
              <Button variant="ghost" onClick={loadSamples}>Load samples</Button>
            </>
          }
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-[360px_minmax(0,1fr)]">
          <div className={cn(selected && 'hidden lg:block')}>
            <div className="mb-3">
              <Segmented
                id="case-filter"
                value={filter}
                onChange={setFilter}
                options={[
                  { value: 'open', label: 'Open', count: cases.filter((c) => c.status !== 'closed').length },
                  { value: 'closed', label: 'Closed', count: cases.filter((c) => c.status === 'closed').length },
                  { value: 'all', label: 'All' },
                ]}
              />
            </div>
            <ul className="space-y-2">
              {list.map((c) => (
                <li key={c.id}>
                  <button
                    onClick={() => navigate('cases', c.id)}
                    className={cn(
                      'relative w-full overflow-hidden rounded-panel border bg-raised py-3.5 pr-4 pl-5 text-left transition-colors',
                      selected?.id === c.id ? 'border-accent' : 'border-line hover:border-line-strong',
                    )}
                  >
                    <span className="absolute inset-y-0 left-0 w-1" style={{ background: sevColor[c.severity] }} />
                    <span className="flex items-center justify-between gap-2 text-xs text-ink-3">
                      <span>{c.caseNumber}</span>
                      <span>{relTime(c.updatedAt)}</span>
                    </span>
                    <span className="mt-1 block text-[14.5px] font-semibold leading-snug text-ink">{c.title}</span>
                    <span className="mt-2 flex items-center gap-2">
                      <SeverityBadge severity={c.severity} />
                      <span className="text-xs text-ink-3">{statusCopy[c.status]}</span>
                    </span>
                  </button>
                </li>
              ))}
              {list.length === 0 && <li className="py-8 text-center text-sm text-ink-3">No cases here.</li>}
            </ul>
          </div>

          <AnimatePresence mode="wait">
            {selected ? (
              <motion.div key={selected.id} initial={{ opacity: 0, x: 12 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0 }} transition={{ type: 'spring', stiffness: 400, damping: 36 }}>
                <CaseDetail c={selected} />
              </motion.div>
            ) : (
              <motion.div key="none" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="hidden lg:block">
                <div className="dot-field flex h-full min-h-[320px] items-center justify-center rounded-panel border border-dashed border-line-strong text-sm text-ink-3">
                  Pick a case to see its timeline.
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      )}

      <NewCaseDialog open={creating} onClose={() => setCreating(false)} />
    </div>
  );
}

function CaseDetail({ c }: { c: InvestigationCase }) {
  const { updateCase, toast, log } = useStore();
  const [entry, setEntry] = useState('');
  const [summary, setSummary] = useState(c.summary);
  useEffect(() => setSummary(c.summary), [c.id, c.summary]);

  const addEntry = () => {
    if (!entry.trim()) return;
    updateCase(c.id, { timeline: [...c.timeline, { time: new Date().toISOString(), event: entry.trim(), source: 'Analyst note' }] });
    setEntry('');
  };

  const setStatus = (status: InvestigationCase['status']) => {
    updateCase(c.id, {
      status,
      timeline: [...c.timeline, { time: new Date().toISOString(), event: `Status changed to ${statusCopy[status].toLowerCase()}`, source: 'Cipher' }],
    });
    log('CASE_UPDATED', `${c.caseNumber} marked ${statusCopy[status].toLowerCase()}`);
    toast(`${c.caseNumber} marked ${statusCopy[status].toLowerCase()}`);
  };

  return (
    <Panel className="p-6">
      <button onClick={() => navigate('cases')} className="mb-4 flex items-center gap-1.5 text-sm text-ink-3 hover:text-ink lg:hidden">
        <ArrowLeft className="size-4" /> All cases
      </button>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[13px] text-ink-3">
            {c.caseNumber} · opened {relTime(c.createdAt)} · lead {c.leadAnalyst}
          </p>
          <h2 className="mt-1 text-2xl font-[650] text-ink">{c.title}</h2>
        </div>
        <Button size="sm" icon={<FileText className="size-4" />} onClick={() => navigate('reports', c.id)}>
          Write report
        </Button>
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-3">
        <Segmented
          id={`status-${c.id}`}
          value={c.status}
          onChange={setStatus}
          options={(Object.keys(statusCopy) as InvestigationCase['status'][]).map((s) => ({ value: s, label: statusCopy[s] }))}
        />
        <select
          aria-label="Severity"
          value={c.severity}
          onChange={(e) => updateCase(c.id, { severity: e.target.value as Severity })}
          className="h-10 rounded-control border border-line bg-sunken px-3 text-sm outline-none focus:border-accent"
        >
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-[minmax(0,1fr)_260px]">
        <div className="min-w-0 space-y-6">
          <div>
            <h3 className="mb-1.5 text-sm font-semibold">Summary</h3>
            <Textarea rows={4} value={summary} onChange={(e) => setSummary(e.target.value)} placeholder="What happened, in two or three sentences" />
            {summary !== c.summary && (
              <Button className="mt-2" size="sm" onClick={() => updateCase(c.id, { summary })}>Save summary</Button>
            )}
          </div>

          <div>
            <h3 className="mb-3 text-sm font-semibold">Timeline</h3>
            <ol className="relative space-y-4 border-l border-line pl-5">
              {c.timeline.map((t, i) => (
                <motion.li key={i} initial={{ opacity: 0, x: -6 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: i * 0.03 }} className="relative">
                  <span
                    className="absolute top-1.5 -left-[25px] size-2.5 rounded-full border-2 border-raised"
                    style={{ background: t.severity ? sevColor[t.severity] : 'var(--accent)' }}
                  />
                  <p className="text-[14px] text-ink">{t.event}</p>
                  <p className="text-xs text-ink-3">
                    {relTime(t.time)} · {t.source}
                  </p>
                </motion.li>
              ))}
            </ol>
            <form
              className="mt-4 flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                addEntry();
              }}
            >
              <Input value={entry} onChange={(e) => setEntry(e.target.value)} placeholder="Add a note or action taken" aria-label="New timeline entry" />
              <Button type="submit" disabled={!entry.trim()} icon={<Send className="size-4" />}>Add</Button>
            </form>
          </div>
        </div>

        <aside className="min-w-0 space-y-5">
          <Side title="Indicators">
            {c.iocs.length ? (
              c.iocs.map((i) => (
                <button key={i} onClick={() => navigate('lookup', i)} className="block w-full rounded-lg px-2 py-1 text-left hover:bg-hover">
                  <Indicator value={i} copy={false} className="w-full" />
                </button>
              ))
            ) : (
              <p className="text-[13px] text-ink-3">None linked.</p>
            )}
          </Side>
          <Side title="Affected assets">
            {c.targetAssets.length ? c.targetAssets.map((a) => <p key={a} className="font-mono text-[13px] break-all text-ink-2">{a}</p>) : <p className="text-[13px] text-ink-3">None recorded.</p>}
          </Side>
          {c.mitreTactics.length > 0 && (
            <Side title="ATT&CK techniques">
              <div className="flex flex-wrap gap-1.5">
                {c.mitreTactics.map((m) => <Tag key={m}>{m}</Tag>)}
              </div>
            </Side>
          )}
        </aside>
      </div>
    </Panel>
  );
}

function Side({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <h4 className="mb-1.5 text-xs font-semibold text-ink-3">{title}</h4>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

function NewCaseDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { createCase, toast } = useStore();
  const [title, setTitle] = useState('');
  const [summary, setSummary] = useState('');
  const [severity, setSeverity] = useState<Severity>('medium');
  const [iocs, setIocs] = useState('');

  const submit = () => {
    if (!title.trim()) return;
    const c = createCase({
      title: title.trim(),
      summary: summary.trim(),
      severity,
      iocs: iocs.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
    });
    toast(`Opened ${c.caseNumber}`);
    setTitle('');
    setSummary('');
    setIocs('');
    onClose();
    navigate('cases', c.id);
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="New case"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit} disabled={!title.trim()}>Open case</Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Title">
          <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Suspicious logins on the VPN gateway" />
        </Field>
        <Field label="Summary" hint="Optional. You can fill this in later.">
          <Textarea rows={3} value={summary} onChange={(e) => setSummary(e.target.value)} />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Severity">
            <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} className="h-10 w-full rounded-control border border-line bg-sunken px-3 text-sm outline-none focus:border-accent">
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </Field>
          <Field label="Indicators" hint="Separated by spaces or commas">
            <Input value={iocs} onChange={(e) => setIocs(e.target.value)} className="font-mono text-[13px]" />
          </Field>
        </div>
      </div>
    </Dialog>
  );
}
