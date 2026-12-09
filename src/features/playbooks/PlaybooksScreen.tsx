import React, { useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Check, CircleDot, Hand, Loader2, Play, RotateCcw, Workflow, Zap } from 'lucide-react';
import { useStore } from '../../state/store';
import { Button, Input, PageHeader, Panel, SeverityBadge, Tag } from '../../ui/primitives';
import { investigateTarget } from '../../services/intelService';
import { levelToSeverity } from '../../lib/format';
import { cn } from '../../lib/cn';
import { refang } from '../../utils/detector';
import { navigate } from '../../app/router';
import type { InvestigationResult, IOCItem } from '../../types';

/**
 * Playbooks are declared as data so new ones can be added without touching
 * the runner. Step kinds:
 *   auto     — runs code, can fail
 *   decision — waits for the analyst to choose
 *   manual   — a checklist item the analyst ticks off
 */
type StepKind = 'auto' | 'decision' | 'manual';
interface RunCtx {
  input: string;
  result?: InvestigationResult;
  choice?: string;
  caseId?: string;
}
interface Step {
  id: string;
  title: string;
  body: string;
  kind: StepKind;
  choices?: { id: string; label: string }[];
}
interface Playbook {
  id: string;
  title: string;
  summary: string;
  needsInput?: string;
  steps: Step[];
}

const PLAYBOOKS: Playbook[] = [
  {
    id: 'triage',
    title: 'Triage a suspicious address',
    summary: 'Look it up, decide, record the decision and get a blocklist entry.',
    needsInput: 'IP address or domain',
    steps: [
      { id: 'lookup', kind: 'auto', title: 'Look it up', body: 'Runs every connected source and scores the evidence.' },
      {
        id: 'decide',
        kind: 'decision',
        title: 'Decide what to do',
        body: 'Review the verdict before anything is recorded.',
        choices: [
          { id: 'block', label: 'Block it' },
          { id: 'watch', label: 'Keep watching' },
          { id: 'dismiss', label: 'Dismiss as benign' },
        ],
      },
      { id: 'record', kind: 'auto', title: 'Record it', body: 'Saves the indicator with your decision and opens a case if you blocked it.' },
      { id: 'handoff', kind: 'manual', title: 'Push the block', body: 'Add it to your firewall blocklist. Export the list from Indicators.' },
    ],
  },
  {
    id: 'phishing',
    title: 'Respond to a reported phish',
    summary: 'The checklist for a user-reported email, from headers to clean-up.',
    steps: [
      { id: 'p1', kind: 'manual', title: 'Pull the headers', body: 'Check SPF, DKIM, DMARC and the real return path.' },
      { id: 'p2', kind: 'manual', title: 'Extract links and attachments', body: 'Paste the email into the copilot to pull indicators out.' },
      { id: 'p3', kind: 'manual', title: 'Find other recipients', body: 'Search the mail gateway for the same sender, subject or URL.' },
      { id: 'p4', kind: 'decision', title: 'Did anyone click?', body: 'Answer to see the right next step.', choices: [{ id: 'yes', label: 'Yes' }, { id: 'no', label: 'No' }] },
      { id: 'p5', kind: 'manual', title: 'Contain', body: 'If yes: reset passwords, revoke sessions, review MFA. Then purge the email from inboxes.' },
    ],
  },
  {
    id: 'ransomware',
    title: 'Contain ransomware',
    summary: 'The first 30 minutes, in order. Do not power hosts off.',
    steps: [
      { id: 'r1', kind: 'manual', title: 'Isolate affected hosts', body: 'Use EDR network containment. Keep them powered on.' },
      { id: 'r2', kind: 'manual', title: 'Disable the accounts involved', body: 'Any account seen on an encrypting host.' },
      { id: 'r3', kind: 'manual', title: 'Protect backups', body: 'Take them offline or switch on immutability.' },
      { id: 'r4', kind: 'manual', title: 'Scope the spread', body: 'Search for the ransom note name and new file extension.' },
      { id: 'r5', kind: 'manual', title: 'Escalate', body: 'Legal, leadership and your insurer. Note the notification window.' },
    ],
  },
];

type StepState = 'idle' | 'running' | 'waiting' | 'done' | 'failed';

export function PlaybooksScreen() {
  const [activeId, setActiveId] = useState(PLAYBOOKS[0].id);
  const pb = PLAYBOOKS.find((p) => p.id === activeId)!;

  return (
    <div className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8">
      <PageHeader title="Playbooks" description="Step-by-step responses. Automatic steps run for you; anything that changes your records waits for your decision." />
      <div className="grid gap-5 lg:grid-cols-[320px_minmax(0,1fr)]">
        <ul className="space-y-2">
          {PLAYBOOKS.map((p) => (
            <li key={p.id}>
              <button
                onClick={() => setActiveId(p.id)}
                className={cn('w-full rounded-panel border px-4 py-3.5 text-left transition-colors', p.id === activeId ? 'border-accent bg-accent-soft' : 'border-line bg-raised hover:border-line-strong')}
              >
                <span className="flex items-center gap-2 text-[14.5px] font-semibold text-ink">
                  <Workflow className="size-4 text-accent" />
                  {p.title}
                </span>
                <span className="mt-1 block text-[13px] text-ink-3">{p.summary}</span>
                <span className="mt-2 block text-xs text-ink-3">{p.steps.length} steps</span>
              </button>
            </li>
          ))}
        </ul>
        <AnimatePresence mode="wait">
          <motion.div key={pb.id} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}>
            <Runner pb={pb} />
          </motion.div>
        </AnimatePresence>
      </div>
    </div>
  );
}

function Runner({ pb }: { pb: Playbook }) {
  const store = useStore();
  const [input, setInput] = useState('');
  const [states, setStates] = useState<StepState[]>(() => pb.steps.map(() => 'idle'));
  const [ctx, setCtx] = useState<RunCtx>({ input: '' });
  const [started, setStarted] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const set = (i: number, s: StepState) => setStates((p) => p.map((x, j) => (j === i ? s : x)));
  const reset = () => {
    setStates(pb.steps.map(() => 'idle'));
    setCtx({ input: '' });
    setStarted(false);
    setError(null);
  };

  async function runFrom(i: number, c: RunCtx) {
    for (let k = i; k < pb.steps.length; k++) {
      const step = pb.steps[k];
      if (step.kind !== 'auto') {
        set(k, 'waiting');
        return;
      }
      set(k, 'running');
      try {
        c = await runAuto(step.id, c);
        setCtx(c);
        set(k, 'done');
      } catch (e) {
        set(k, 'failed');
        setError(e instanceof Error ? e.message : 'Step failed.');
        return;
      }
    }
  }

  async function runAuto(stepId: string, c: RunCtx): Promise<RunCtx> {
    if (stepId === 'lookup') {
      const [r] = await Promise.all([investigateTarget(c.input, store.backend.online), new Promise((res) => setTimeout(res, 900))]);
      store.recordResult(r);
      return { ...c, result: r };
    }
    if (stepId === 'record') {
      const r = c.result!;
      const status: IOCItem['status'] = c.choice === 'block' ? 'blocked' : c.choice === 'dismiss' ? 'mitigated' : 'investigating';
      store.saveIoc({
        value: r.target,
        type: (['ipv4', 'ipv6', 'domain', 'url'].includes(r.type) ? r.type : 'domain') as IOCItem['type'],
        severity: levelToSeverity(r.threatLevel),
        confidence: r.confidence,
        status,
        threatType: `Playbook: ${c.choice}`,
        source: 'Triage playbook',
      });
      let caseId: string | undefined;
      if (c.choice === 'block') {
        caseId = store.createCase({
          title: `Blocked ${r.target}`,
          severity: levelToSeverity(r.threatLevel),
          iocs: [r.target],
          summary: `Blocked after triage. Score ${r.score}/100.`,
          blastRadiusScore: r.score,
        }).id;
      }
      await new Promise((res) => setTimeout(res, 500));
      return { ...c, caseId };
    }
    return c;
  }

  const start = () => {
    setError(null);
    const c = { input: refang(input.trim()) };
    setCtx(c);
    setStarted(true);
    runFrom(0, c);
  };

  const choose = (i: number, choice: string) => {
    set(i, 'done');
    const c = { ...ctx, choice };
    setCtx(c);
    runFrom(i + 1, c);
  };

  const tick = (i: number) => {
    set(i, 'done');
    runFrom(i + 1, ctx);
  };

  const finished = states.every((s) => s === 'done');

  return (
    <Panel className="p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-xl font-[650]">{pb.title}</h2>
        {started && (
          <Button size="sm" variant="ghost" icon={<RotateCcw className="size-4" />} onClick={reset}>
            Start over
          </Button>
        )}
      </div>

      {!started && (
        <form
          className="mt-4 flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            start();
          }}
        >
          {pb.needsInput && (
            <Input className="max-w-sm font-mono text-[13px]" value={input} onChange={(e) => setInput(e.target.value)} placeholder={pb.needsInput} aria-label={pb.needsInput} />
          )}
          <Button type="submit" variant="primary" icon={<Play className="size-4" />} disabled={!!pb.needsInput && !input.trim()}>
            Start playbook
          </Button>
        </form>
      )}

      <ol className="relative mt-6">
        {pb.steps.map((s, i) => {
          const st = states[i];
          const last = i === pb.steps.length - 1;
          return (
            <li key={s.id} className="relative flex gap-4 pb-6 last:pb-0">
              {!last && (
                <span className="absolute top-9 bottom-0 left-[17px] w-0.5 overflow-hidden rounded bg-line">
                  <motion.span className="thermal block w-full" initial={{ height: 0 }} animate={{ height: st === 'done' ? '100%' : 0 }} transition={{ duration: 0.5 }} />
                </span>
              )}
              <motion.span
                animate={{ scale: st === 'running' || st === 'waiting' ? [1, 1.08, 1] : 1 }}
                transition={{ repeat: st === 'running' || st === 'waiting' ? Infinity : 0, duration: 1.4 }}
                className={cn(
                  'relative z-10 flex size-9 shrink-0 items-center justify-center rounded-xl border',
                  st === 'done' && 'border-transparent bg-safe/15 text-safe',
                  st === 'running' && 'border-accent bg-accent-soft text-accent',
                  st === 'waiting' && 'border-critical bg-critical/12 text-critical',
                  st === 'failed' && 'border-high bg-high/12 text-high',
                  st === 'idle' && 'border-line bg-sunken text-ink-3',
                )}
              >
                {st === 'done' ? <Check className="size-4" /> : st === 'running' ? <Loader2 className="size-4 animate-spin" /> : s.kind === 'auto' ? <Zap className="size-4" /> : s.kind === 'decision' ? <Hand className="size-4" /> : <CircleDot className="size-4" />}
              </motion.span>
              <div className="min-w-0 flex-1 pt-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[15px] font-semibold text-ink">{s.title}</span>
                  <Tag>{s.kind === 'auto' ? 'automatic' : s.kind === 'decision' ? 'your call' : 'checklist'}</Tag>
                </div>
                <p className="mt-0.5 text-[13.5px] text-ink-3">{s.body}</p>

                {s.id === 'lookup' && ctx.result && (
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[13px]">
                    <SeverityBadge severity={levelToSeverity(ctx.result.threatLevel)} label={`${ctx.result.score} · ${ctx.result.verdict}`} />
                    <button className="text-accent hover:underline" onClick={() => navigate('lookup', ctx.result!.target)}>See evidence</button>
                  </div>
                )}
                {s.id === 'record' && st === 'done' && (
                  <p className="mt-2 text-[13px] text-ink-2">
                    Saved to indicators{ctx.caseId ? ' and opened a case. ' : '. '}
                    {ctx.caseId && <button className="text-accent hover:underline" onClick={() => navigate('cases', ctx.caseId)}>Open the case</button>}
                  </p>
                )}
                {st === 'waiting' && s.kind === 'decision' && (
                  <motion.div initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="mt-3 flex flex-wrap gap-2">
                    {s.choices!.map((c, j) => (
                      <Button key={c.id} size="sm" variant={j === 0 ? 'primary' : 'secondary'} onClick={() => choose(i, c.id)}>
                        {c.label}
                      </Button>
                    ))}
                  </motion.div>
                )}
                {st === 'waiting' && s.kind === 'manual' && (
                  <motion.div initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="mt-3">
                    <Button size="sm" variant="primary" icon={<Check className="size-4" />} onClick={() => tick(i)}>
                      Mark done
                    </Button>
                  </motion.div>
                )}
                {s.kind === 'decision' && st === 'done' && ctx.choice && pb.id === 'triage' && (
                  <p className="mt-1.5 text-[13px] text-ink-2">You chose: {s.choices!.find((c) => c.id === ctx.choice)?.label}</p>
                )}
              </div>
            </li>
          );
        })}
      </ol>

      {error && <p className="mt-4 text-sm text-high">{error}</p>}
      <AnimatePresence>
        {finished && (
          <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="mt-6 flex items-center gap-3 rounded-xl bg-safe/12 px-4 py-3 text-sm text-safe">
            <Check className="size-4" /> Playbook complete.
          </motion.div>
        )}
      </AnimatePresence>
    </Panel>
  );
}
