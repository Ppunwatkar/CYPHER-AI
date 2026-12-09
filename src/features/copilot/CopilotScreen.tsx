import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import {
  ArrowUp,
  Check,
  ChevronDown,
  Copy,
  Crosshair,
  FileUp,
  Paperclip,
  RotateCcw,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import type { CopilotMessage, ExtractedIndicator, KnowledgeDoc } from '../../types';
import { useStore } from '../../state/store';
import { askCopilot, MODELS, type ModelId } from '../../services/copilotService';
import { guessType, investigateTarget } from '../../services/intelService';
import { extractIndicators, refang } from '../../utils/detector';
import { clockTime, nowIso, uid } from '../../lib/format';
import { cn } from '../../lib/cn';
import { Button, IconButton, Indicator, SeverityBadge, Tag } from '../../ui/primitives';
import { EvidenceReport, InvestigationProgress } from '../intel/EvidenceReport';
import { CipherMark } from '../../app/CipherMark';
import { useRoute } from '../../app/router';

const STARTERS = [
  { title: 'Investigate an address', prompt: 'investigate 185.220.101.5' },
  { title: 'Write a detection rule', prompt: 'Write a Sigma rule for encoded PowerShell launched by an unusual parent' },
  { title: 'Triage a phishing email', prompt: 'Give me a phishing triage checklist' },
  { title: 'Understand an actor', prompt: 'Summarise APT29 tradecraft and what I should check first' },
];

const INVESTIGATE_VERB = /^(investigate|check|lookup|look up|scan|analy[sz]e|enrich|triage)\b/i;
const TEXT_FILES = /\.(txt|log|csv|json|md|eml|ioc|tsv|xml|yaml|yml|conf)$/i;

export function CopilotScreen() {
  const store = useStore();
  const { chat, setChat, backend, activeTarget, docs, addDoc, recordResult, setActiveTarget, toast } = store;
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [model, setModel] = useState<ModelId>(() => (backend.ai ? 'gemini-2.5-flash' : 'local'));
  const [dragging, setDragging] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const route = useRoute();

  // Pick the AI model automatically once the backend reports it's available.
  useEffect(() => {
    if (backend.ai && model === 'local') setModel('gemini-2.5-flash');
  }, [backend.ai]); // eslint-disable-line react-hooks/exhaustive-deps

  // Deep link: #/copilot?q=...
  useEffect(() => {
    const q = route.query.get('q');
    if (q) {
      history.replaceState(null, '', '#/copilot');
      send(q);
    }
  }, [route.query]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    scroller.current?.scrollTo({ top: scroller.current.scrollHeight, behavior: 'smooth' });
  }, [chat.length, busy, chat[chat.length - 1]?.investigation?.phase]);

  const patch = (id: string, p: Partial<CopilotMessage>) =>
    setChat((prev) => prev.map((m) => (m.id === id ? { ...m, ...p } : m)));

  async function runInvestigation(msgId: string, target: string, type: string) {
    patch(msgId, { investigation: { phase: 'running', target, type } });
    const started = Date.now();
    try {
      const result = await investigateTarget(target, backend.online);
      const wait = Math.max(0, 1600 - (Date.now() - started)); // let the progress read as progress
      await new Promise((r) => setTimeout(r, wait));
      patch(msgId, { investigation: { phase: 'done', target, type, result } });
      recordResult(result);
    } catch (e) {
      patch(msgId, {
        investigation: { phase: 'failed', target, type, error: e instanceof Error ? e.message : 'Investigation failed.' },
      });
    }
  }

  async function send(raw?: string) {
    const text = (raw ?? input).trim();
    if (!text || busy) return;
    setInput('');
    const userMsg: CopilotMessage = { id: uid('m'), role: 'user', content: text, createdAt: nowIso() };
    const history = [...chat, userMsg];
    setChat(history);

    // Investigation intent: a verb + indicator, or a bare indicator on its own.
    const found = extractIndicators(text);
    const bare = found.length === 1 && refang(text).replace(/^(investigate|check|lookup|scan)\s+/i, '').trim() === found[0].value;
    if (found.length && (INVESTIGATE_VERB.test(text) || bare)) {
      const target = found[0].value.split('/')[0];
      setChat((p) => [
        ...p,
        {
          id: uid('m'),
          role: 'assistant',
          content: '',
          createdAt: nowIso(),
          investigation: { phase: 'scope', target, type: guessType(target) },
        },
      ]);
      return;
    }

    setBusy(true);
    const reply = await askCopilot(history, { model, aiAvailable: backend.ai, target: activeTarget?.value, docs });
    setBusy(false);
    setChat((p) => [
      ...p,
      {
        id: uid('m'),
        role: 'assistant',
        content: reply.content,
        createdAt: nowIso(),
        engine: reply.engine,
        model: reply.model,
        note: reply.note,
        indicators: found.length ? found : undefined,
      },
    ]);
  }

  async function ingestFile(file: File) {
    if (!TEXT_FILES.test(file.name) && !file.type.startsWith('text/')) {
      toast(`${file.name} isn't a text file. Export it as .txt, .log, .csv or .json and try again.`, 'error');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      toast('That file is over 5 MB. Split it into smaller pieces first.', 'error');
      return;
    }
    const text = await file.text();
    const indicators = extractIndicators(text);
    const doc: KnowledgeDoc = {
      id: uid('doc'),
      name: file.name,
      size: file.size,
      addedAt: nowIso(),
      text: text.slice(0, 400_000),
      indicators,
    };
    addDoc(doc);
    setChat((p) => [
      ...p,
      { id: uid('m'), role: 'user', content: `Added **${file.name}** (${(file.size / 1024).toFixed(1)} KB)`, createdAt: nowIso() },
      {
        id: uid('m'),
        role: 'assistant',
        content: indicators.length
          ? `I found **${indicators.length} indicator${indicators.length > 1 ? 's' : ''}** in ${file.name}. Pick one to investigate, or save them all from Knowledge. The file is now searchable when you ask about your documents.`
          : `I read ${file.name} but found no IPs, domains, URLs, hashes or CVEs in it. It's saved to Knowledge so you can ask questions about it.`,
        createdAt: nowIso(),
        engine: 'local',
        indicators,
      },
    ]);
  }

  const newSession = () => {
    setChat([]);
    inputRef.current?.focus();
  };

  const empty = chat.length === 0;
  const currentModel = MODELS.find((m) => m.id === model)!;

  return (
    <div
      className="relative flex h-full min-h-0"
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const f = e.dataTransfer.files?.[0];
        if (f) ingestFile(f);
      }}
    >
      <input
        ref={fileRef}
        type="file"
        hidden
        accept=".txt,.log,.csv,.json,.md,.eml,.tsv,.xml,.yaml,.yml,.conf,text/*"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) ingestFile(f);
          e.target.value = '';
        }}
      />

      <AnimatePresence>
        {dragging && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="pointer-events-none absolute inset-3 z-30 flex flex-col items-center justify-center rounded-sheet border-2 border-dashed border-accent bg-bg/85 backdrop-blur-sm"
          >
            <FileUp className="size-10 text-accent" />
            <p className="mt-3 text-lg font-semibold">Drop to extract indicators</p>
            <p className="text-sm text-ink-3">Logs, CSV, JSON or plain text up to 5 MB</p>
          </motion.div>
        )}
      </AnimatePresence>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Conversation */}
        <div ref={scroller} className="scroll-thin flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[780px] px-4 pt-6 pb-8 sm:px-6">
            {empty ? (
              <Welcome onPick={(p) => send(p)} aiReady={backend.ai} />
            ) : (
              <div className="space-y-6">
                {chat.map((m) => (
                  <Message
                    key={m.id}
                    m={m}
                    onRun={(t, ty) => runInvestigation(m.id, t, ty)}
                    onCancel={() => patch(m.id, { investigation: { ...m.investigation!, phase: 'cancelled' } })}
                    onAsk={(q) => send(q)}
                  />
                ))}
                {busy && <Thinking engine={model === 'local' || !backend.ai ? 'local' : 'gemini'} />}
              </div>
            )}
          </div>
        </div>

        {/* Composer */}
        <div className="border-t border-line bg-bg/80 px-4 pt-3 pb-4 backdrop-blur sm:px-6">
          <div className="mx-auto w-full max-w-[780px]">
            {activeTarget && (
              <div className="mb-2 flex items-center gap-2 text-[13px] text-ink-3">
                <Crosshair className="size-3.5 text-accent" />
                <span>Scoped to</span>
                <span className="font-mono text-ink">{activeTarget.value}</span>
                <button
                  className="rounded p-0.5 hover:bg-hover hover:text-ink"
                  aria-label="Clear target scope"
                  onClick={() => setActiveTarget(null)}
                >
                  <X className="size-3.5" />
                </button>
                <button
                  className="ml-auto text-accent hover:underline"
                  onClick={() => send(`investigate ${activeTarget.value}`)}
                >
                  Investigate it
                </button>
              </div>
            )}
            <div className="rounded-2xl border border-line bg-raised shadow-float transition-[border,box-shadow] focus-within:border-accent focus-within:shadow-glow">
              <textarea
                ref={inputRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    send();
                  }
                }}
                rows={Math.min(6, Math.max(1, input.split('\n').length))}
                placeholder="Ask anything, or paste an IP, domain, hash or CVE"
                aria-label="Message the copilot"
                className="block w-full resize-none bg-transparent px-4 pt-3.5 pb-1 text-[15px] text-ink outline-none placeholder:text-ink-3"
              />
              <div className="flex items-center gap-1 px-2 pb-2">
                <IconButton label="Attach a log or text file" onClick={() => fileRef.current?.click()}>
                  <Paperclip className="size-[18px]" />
                </IconButton>
                <ModelPicker value={model} onChange={setModel} aiReady={backend.ai} />
                {!empty && (
                  <IconButton label="Start a new conversation" onClick={newSession}>
                    <RotateCcw className="size-[17px]" />
                  </IconButton>
                )}
                <div className="flex-1" />
                <motion.button
                  whileTap={{ scale: 0.92 }}
                  onClick={() => send()}
                  disabled={!input.trim() || busy}
                  aria-label="Send"
                  className="flex size-9 items-center justify-center rounded-xl bg-accent text-accent-ink transition-opacity disabled:opacity-30"
                >
                  <ArrowUp className="size-[18px]" strokeWidth={2.4} />
                </motion.button>
              </div>
            </div>
            <p className="mt-2 text-center text-xs text-ink-3">
              {currentModel.id === 'local' || !backend.ai
                ? 'Local engine answers from built-in playbooks. Connect Gemini in Settings for open-ended answers.'
                : `${currentModel.label} can be wrong. Verify before you block or isolate anything.`}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ----------------------------------------------------------------------- */

function Welcome({ onPick, aiReady }: { onPick: (p: string) => void; aiReady: boolean }) {
  return (
    <div className="flex min-h-[58vh] flex-col justify-center">
      <motion.div initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }} transition={{ type: 'spring', stiffness: 260, damping: 22 }}>
        <CipherMark size={52} animated />
      </motion.div>
      <motion.h1
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.08 }}
        className="mt-6 text-[34px] font-[650] text-ink sm:text-[40px]"
      >
        What are we looking at?
      </motion.h1>
      <motion.p initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.16 }} className="mt-2 max-w-lg text-[15px] text-ink-3">
        Paste an indicator to investigate it, drop a log file to pull indicators out, or ask for a rule, a checklist or a second opinion.
        {!aiReady && ' Running on the local engine.'}
      </motion.p>
      <motion.div
        className="mt-8 grid gap-2.5 sm:grid-cols-2"
        initial="hidden"
        animate="show"
        variants={{ hidden: {}, show: { transition: { staggerChildren: 0.06, delayChildren: 0.2 } } }}
      >
        {STARTERS.map((s) => (
          <motion.button
            key={s.title}
            variants={{ hidden: { opacity: 0, y: 10 }, show: { opacity: 1, y: 0 } }}
            whileHover={{ y: -2 }}
            onClick={() => onPick(s.prompt)}
            className="group rounded-panel border border-line bg-raised px-4 py-3.5 text-left transition-colors hover:border-line-strong"
          >
            <span className="block text-sm font-semibold text-ink">{s.title}</span>
            <span className="mt-0.5 block truncate text-[13px] text-ink-3 group-hover:text-ink-2">{s.prompt}</span>
          </motion.button>
        ))}
      </motion.div>
    </div>
  );
}

function Thinking({ engine }: { engine: 'gemini' | 'local' }) {
  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="flex items-center gap-3">
      <CipherMark size={28} animated />
      <div className="flex items-center gap-1.5">
        {[0, 1, 2].map((i) => (
          <motion.span
            key={i}
            className="size-1.5 rounded-full bg-accent"
            animate={{ opacity: [0.2, 1, 0.2], y: [0, -3, 0] }}
            transition={{ duration: 1, repeat: Infinity, delay: i * 0.15 }}
          />
        ))}
      </div>
      <span className="text-[13px] text-ink-3">{engine === 'gemini' ? 'Thinking' : 'Checking playbooks'}</span>
    </motion.div>
  );
}

function ModelPicker({ value, onChange, aiReady }: { value: ModelId; onChange: (m: ModelId) => void; aiReady: boolean }) {
  const [open, setOpen] = useState(false);
  const cur = MODELS.find((m) => m.id === value)!;
  return (
    <div className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex h-9 items-center gap-1.5 rounded-control px-2.5 text-[13px] font-medium text-ink-2 hover:bg-hover hover:text-ink"
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <Sparkles className="size-4 text-accent" />
        {cur.label}
        <ChevronDown className="size-3.5" />
      </button>
      <AnimatePresence>
        {open && (
          <>
            <div className="fixed inset-0 z-10" onClick={() => setOpen(false)} />
            <motion.ul
              role="listbox"
              initial={{ opacity: 0, y: 6, scale: 0.97 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 6, scale: 0.97 }}
              transition={{ duration: 0.14 }}
              className="absolute bottom-11 left-0 z-20 w-64 origin-bottom-left rounded-xl border border-line bg-raised p-1.5 shadow-float"
            >
              {MODELS.map((m) => {
                const disabled = m.id !== 'local' && !aiReady;
                return (
                  <li key={m.id}>
                    <button
                      disabled={disabled}
                      onClick={() => {
                        onChange(m.id);
                        setOpen(false);
                      }}
                      className={cn(
                        'flex w-full items-start gap-2 rounded-lg px-2.5 py-2 text-left transition-colors',
                        disabled ? 'opacity-45' : 'hover:bg-hover',
                      )}
                    >
                      <span className="mt-0.5 size-4">{m.id === value && <Check className="size-4 text-accent" />}</span>
                      <span>
                        <span className="block text-sm font-medium text-ink">{m.label}</span>
                        <span className="block text-xs text-ink-3">{disabled ? 'Needs GEMINI_API_KEY on the backend' : m.hint}</span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </motion.ul>
          </>
        )}
      </AnimatePresence>
    </div>
  );
}

/* ----------------------------------------------------------------------- */

function Message({
  m,
  onRun,
  onCancel,
  onAsk,
}: {
  m: CopilotMessage;
  onRun: (target: string, type: string) => void;
  onCancel: () => void;
  onAsk: (q: string) => void;
}) {
  if (m.role === 'user') {
    return (
      <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="flex justify-end">
        <div className="max-w-[85%] rounded-2xl rounded-br-md bg-accent-soft px-4 py-2.5 text-[15px] text-ink">
          <ReactMarkdown>{m.content}</ReactMarkdown>
        </div>
      </motion.div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ type: 'spring', stiffness: 300, damping: 30 }}
      className="flex gap-3"
    >
      <div className="pt-0.5">
        <CipherMark size={28} />
      </div>
      <div className="min-w-0 flex-1">
        {m.investigation ? (
          <InvestigationBlock m={m} onRun={onRun} onCancel={onCancel} onAsk={onAsk} />
        ) : (
          <>
            <Revealed>
              <div className="prose-cipher">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>{m.content}</ReactMarkdown>
              </div>
            </Revealed>
            {m.indicators && m.indicators.length > 0 && <IndicatorChips items={m.indicators} onAsk={onAsk} />}
            <MessageMeta m={m} />
          </>
        )}
      </div>
    </motion.div>
  );
}

/** Answer reveal: a soft top-to-bottom mask wipe instead of fake typing. */
function Revealed({ children }: { children: React.ReactNode }) {
  return (
    <motion.div
      initial={{ clipPath: 'inset(0 0 100% 0)', opacity: 0.4 }}
      animate={{ clipPath: 'inset(0 0 0% 0)', opacity: 1 }}
      transition={{ duration: 0.55, ease: [0.2, 0.8, 0.2, 1] }}
    >
      {children}
    </motion.div>
  );
}

function MessageMeta({ m }: { m: CopilotMessage }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-ink-3">
      {m.engine && <span>{m.engine === 'gemini' ? m.model : 'Local engine'}</span>}
      <span>{clockTime(new Date(m.createdAt))}</span>
      <button
        onClick={() => {
          navigator.clipboard?.writeText(m.content);
          setCopied(true);
          setTimeout(() => setCopied(false), 1400);
        }}
        className="inline-flex items-center gap-1 rounded px-1 py-0.5 hover:bg-hover hover:text-ink"
      >
        {copied ? <Check className="size-3.5 text-safe" /> : <Copy className="size-3.5" />}
        {copied ? 'Copied' : 'Copy'}
      </button>
      {m.note && <span className="w-full text-[12.5px] text-critical">{m.note}</span>}
    </div>
  );
}

function IndicatorChips({ items, onAsk }: { items: ExtractedIndicator[]; onAsk: (q: string) => void }) {
  const { saveIoc, toast } = useStore();
  const shown = items.slice(0, 12);
  return (
    <div className="mt-3 rounded-xl border border-line bg-sunken p-3">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[13px] font-semibold text-ink">Indicators found</span>
        <button
          className="text-[13px] text-accent hover:underline"
          onClick={() => {
            items.forEach((i) =>
              saveIoc({ value: i.value, type: (i.type === 'email' ? 'domain' : i.type) as never, severity: i.severity, source: 'Copilot extraction' }),
            );
            toast(`Saved ${items.length} indicators`);
          }}
        >
          Save all {items.length}
        </button>
      </div>
      <ul className="space-y-1">
        {shown.map((i) => (
          <li key={i.type + i.value} className="flex items-center gap-2 rounded-lg px-1.5 py-1 hover:bg-hover">
            <SeverityBadge severity={i.severity} label={i.type} />
            <Indicator value={i.value} className="flex-1" />
            {i.type !== 'email' && (
              <button className="flex items-center gap-1 text-[13px] text-accent hover:underline" onClick={() => onAsk(`investigate ${i.value}`)}>
                <Search className="size-3.5" />
                Investigate
              </button>
            )}
          </li>
        ))}
      </ul>
      {items.length > shown.length && <p className="mt-1.5 px-1.5 text-xs text-ink-3">And {items.length - shown.length} more in Knowledge.</p>}
    </div>
  );
}

function InvestigationBlock({
  m,
  onRun,
  onCancel,
  onAsk,
}: {
  m: CopilotMessage;
  onRun: (target: string, type: string) => void;
  onCancel: () => void;
  onAsk: (q: string) => void;
}) {
  const inv = m.investigation!;
  const { backend } = useStore();
  const sources = useMemo(() => {
    if (!backend.online) return ['Sample data (backend offline)'];
    return backend.connectors.filter((c) => c.name !== 'Gemini' && c.state === 'ready').map((c) => c.name);
  }, [backend]);

  return (
    <motion.div layout className="rounded-panel border border-line bg-raised p-5">
      <AnimatePresence mode="wait" initial={false}>
        {inv.phase === 'scope' && (
          <motion.div key="scope" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
            <p className="text-[15px] text-ink">
              Investigate <span className="font-mono">{inv.target}</span>?
            </p>
            <p className="mt-1 text-[13.5px] text-ink-3">
              Passive lookups only. Nothing is sent to the target itself. Sources:{' '}
              {sources.length ? sources.join(', ') : 'none connected yet'}.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button variant="primary" size="sm" data-autofocus onClick={() => onRun(inv.target, inv.type)} icon={<Search className="size-4" />}>
                Run investigation
              </Button>
              <Button variant="ghost" size="sm" onClick={onCancel}>
                Not now
              </Button>
            </div>
          </motion.div>
        )}
        {inv.phase === 'running' && (
          <motion.div key="run" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
            <p className="mb-3 text-[15px] text-ink">Investigating…</p>
            <InvestigationProgress target={inv.target} />
          </motion.div>
        )}
        {inv.phase === 'done' && inv.result && (
          <motion.div key="done" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
            <EvidenceReport result={inv.result} compact onAsk={onAsk} />
          </motion.div>
        )}
        {inv.phase === 'cancelled' && (
          <motion.p key="cancel" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="text-[14px] text-ink-3">
            Skipped investigating <span className="font-mono">{inv.target}</span>.{' '}
            <button className="text-accent hover:underline" onClick={() => onRun(inv.target, inv.type)}>
              Run it anyway
            </button>
          </motion.p>
        )}
        {inv.phase === 'failed' && (
          <motion.div key="fail" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
            <p className="text-[14px] text-high">{inv.error}</p>
            <Button className="mt-3" size="sm" onClick={() => onRun(inv.target, inv.type)}>
              Try again
            </Button>
          </motion.div>
        )}
      </AnimatePresence>
      {inv.phase !== 'done' && inv.phase !== 'cancelled' && (
        <div className="mt-4 flex items-center gap-2 border-t border-line pt-3 text-xs text-ink-3">
          <Tag>{inv.type.toUpperCase()}</Tag>
          {backend.online ? 'Live connectors' : 'Backend offline, sample data will be used'}
        </div>
      )}
    </motion.div>
  );
}
