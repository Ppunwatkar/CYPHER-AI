import React, { useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { BookOpen, FileText, Search, ShieldPlus, Trash2, Upload } from 'lucide-react';
import { useStore } from '../../state/store';
import { Button, EmptyState, Input, PageHeader, Panel, SeverityBadge, Tag } from '../../ui/primitives';
import { extractIndicators } from '../../utils/detector';
import { nowIso, relTime, uid } from '../../lib/format';
import { cn } from '../../lib/cn';
import type { IOCItem, KnowledgeDoc } from '../../types';

const TEXT = /\.(txt|log|csv|json|md|eml|ioc|tsv|xml|yaml|yml|conf)$/i;

export function KnowledgeScreen() {
  const { docs, addDoc, removeDoc, saveIoc, toast } = useStore();
  const [q, setQ] = useState('');
  const [openId, setOpenId] = useState<string | null>(null);
  const [drag, setDrag] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const ingest = async (files: FileList | File[]) => {
    let added = 0;
    for (const f of Array.from(files)) {
      if (!TEXT.test(f.name) && !f.type.startsWith('text/')) {
        toast(`${f.name} skipped. Only text files are supported: export PDFs and Word files as .txt first.`, 'error');
        continue;
      }
      if (f.size > 5 * 1024 * 1024) {
        toast(`${f.name} skipped: over 5 MB.`, 'error');
        continue;
      }
      const text = await f.text();
      const doc: KnowledgeDoc = { id: uid('doc'), name: f.name, size: f.size, addedAt: nowIso(), text: text.slice(0, 400_000), indicators: extractIndicators(text) };
      addDoc(doc);
      added++;
    }
    if (added) toast(`Added ${added} document${added > 1 ? 's' : ''}`);
  };

  const hits = useMemo(() => {
    const n = q.trim().toLowerCase();
    if (n.length < 2) return [];
    const out: { doc: KnowledgeDoc; line: string; idx: number }[] = [];
    for (const d of docs) {
      d.text.split(/\r?\n/).forEach((line, idx) => {
        if (line.toLowerCase().includes(n) && out.length < 60) out.push({ doc: d, line: line.trim(), idx });
      });
    }
    return out;
  }, [docs, q]);

  return (
    <div
      className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8"
      onDragOver={(e) => {
        e.preventDefault();
        setDrag(true);
      }}
      onDragLeave={() => setDrag(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDrag(false);
        ingest(e.dataTransfer.files);
      }}
    >
      <input ref={fileRef} type="file" multiple hidden accept=".txt,.log,.csv,.json,.md,.eml,.tsv,.xml,.yaml,.yml,.conf,text/*" onChange={(e) => e.target.files && ingest(e.target.files)} />
      <PageHeader
        title="Knowledge"
        description="Runbooks, policies, threat reports and logs. Search across all of them, and the copilot can quote them back to you."
        actions={
          <Button variant="primary" icon={<Upload className="size-4" />} onClick={() => fileRef.current?.click()}>
            Add documents
          </Button>
        }
      />

      {docs.length === 0 ? (
        <EmptyState
          className={cn(drag && 'border-accent')}
          icon={<BookOpen className="size-6" />}
          title="Drop your runbooks here"
          body="Text, Markdown, CSV, JSON and log files up to 5 MB. Everything stays in this browser."
          actions={<Button variant="primary" onClick={() => fileRef.current?.click()}>Choose files</Button>}
        />
      ) : (
        <>
          <div className="relative mb-5">
            <Search className="pointer-events-none absolute top-1/2 left-4 size-[18px] -translate-y-1/2 text-ink-3" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${docs.length} documents`} className="h-12 rounded-2xl pl-11 text-[15px]" aria-label="Search documents" />
          </div>

          <AnimatePresence mode="wait">
            {q.trim().length >= 2 ? (
              <motion.div key="hits" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                <Panel>
                  <p className="px-5 pt-4 pb-2 text-sm text-ink-3">{hits.length ? `${hits.length}${hits.length === 60 ? '+' : ''} matching lines` : 'No matches.'}</p>
                  <ul className="px-2 pb-2">
                    {hits.map((h, i) => (
                      <li key={i} className="rounded-xl px-3 py-2.5 hover:bg-hover">
                        <p className="text-[13.5px] text-ink-2">
                          <Highlight text={h.line.slice(0, 280)} needle={q.trim()} />
                        </p>
                        <p className="mt-0.5 text-xs text-ink-3">
                          {h.doc.name}, line {h.idx + 1}
                        </p>
                      </li>
                    ))}
                  </ul>
                </Panel>
              </motion.div>
            ) : (
              <motion.ul key="docs" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="grid gap-3 md:grid-cols-2">
                {docs.map((d) => (
                  <li key={d.id}>
                    <Panel className="flex h-full flex-col p-5">
                      <div className="flex items-start gap-3">
                        <FileText className="mt-0.5 size-5 shrink-0 text-accent" />
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-[15px] font-semibold text-ink">{d.name}</p>
                          <p className="text-xs text-ink-3">
                            {(d.size / 1024).toFixed(1)} KB · added {relTime(d.addedAt)}
                          </p>
                        </div>
                        <button aria-label={`Remove ${d.name}`} onClick={() => removeDoc(d.id)} className="rounded-lg p-1.5 text-ink-3 hover:bg-hover hover:text-high">
                          <Trash2 className="size-4" />
                        </button>
                      </div>
                      <p className="mt-3 line-clamp-3 flex-1 text-[13px] text-ink-3">{d.text.slice(0, 300)}</p>
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        <Tag tone={d.indicators.length ? 'accent' : 'neutral'}>
                          {d.indicators.length} indicator{d.indicators.length === 1 ? '' : 's'}
                        </Tag>
                        {d.indicators.length > 0 && (
                          <>
                            <button className="text-[13px] text-accent hover:underline" onClick={() => setOpenId(openId === d.id ? null : d.id)}>
                              {openId === d.id ? 'Hide' : 'Show'}
                            </button>
                            <button
                              className="ml-auto flex items-center gap-1 text-[13px] text-accent hover:underline"
                              onClick={() => {
                                d.indicators.filter((i) => i.type !== 'email').forEach((i) =>
                                  saveIoc({ value: i.value, type: i.type as IOCItem['type'], severity: i.severity, source: d.name }),
                                );
                                toast(`Saved indicators from ${d.name}`);
                              }}
                            >
                              <ShieldPlus className="size-3.5" /> Save all
                            </button>
                          </>
                        )}
                      </div>
                      <AnimatePresence>
                        {openId === d.id && (
                          <motion.ul initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="mt-3 space-y-1 overflow-hidden">
                            {d.indicators.slice(0, 30).map((i) => (
                              <li key={i.type + i.value} className="flex items-center gap-2">
                                <SeverityBadge severity={i.severity} label={i.type} />
                                <span className="truncate font-mono text-[12.5px] text-ink-2">{i.value}</span>
                              </li>
                            ))}
                          </motion.ul>
                        )}
                      </AnimatePresence>
                    </Panel>
                  </li>
                ))}
              </motion.ul>
            )}
          </AnimatePresence>
        </>
      )}
    </div>
  );
}

function Highlight({ text, needle }: { text: string; needle: string }) {
  const i = text.toLowerCase().indexOf(needle.toLowerCase());
  if (i < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, i)}
      <mark className="rounded bg-accent-soft px-0.5 text-ink">{text.slice(i, i + needle.length)}</mark>
      {text.slice(i + needle.length)}
    </>
  );
}
