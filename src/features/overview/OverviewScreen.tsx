import React, { useMemo, useState } from 'react';
import { motion } from 'motion/react';
import { ArrowUpRight, Briefcase, Check, Crosshair, Database, MessageSquareText, Search } from 'lucide-react';
import { useStore } from '../../state/store';
import { navigate } from '../../app/router';
import { Button, Panel, PanelHeader, SeverityBadge, StatusDot, rise, stagger } from '../../ui/primitives';
import { CountUp, HeatBar } from '../../ui/overlays';
import { levelToSeverity, relTime, scoreToSeverity, sevColor } from '../../lib/format';
import { cn } from '../../lib/cn';

interface HeatPoint {
  id: string;
  label: string;
  score: number;
  kind: 'target' | 'indicator';
  go: () => void;
}

export function OverviewScreen() {
  const { targets, iocs, cases, audit, backend, user, loadSamples, results } = useStore();
  const [query, setQuery] = useState('');

  const points: HeatPoint[] = useMemo(
    () => [
      ...targets.filter((t) => t.verdict !== 'unknown').map((t) => ({
        id: t.id,
        label: t.value,
        score: t.threatScore,
        kind: 'target' as const,
        go: () => navigate('targets', t.id),
      })),
      ...iocs.map((i) => ({
        id: i.id,
        label: i.value,
        score: i.confidence * ({ critical: 1, high: 0.8, medium: 0.5, low: 0.25 }[i.severity] ?? 0.5),
        kind: 'indicator' as const,
        go: () => navigate('indicators', i.id),
      })),
    ],
    [targets, iocs],
  ).filter((p, i, all) => all.findIndex((x) => x.label.toLowerCase() === p.label.toLowerCase()) === i);

  const hot = points.filter((p) => p.score >= 55).length;
  const openCases = cases.filter((c) => c.status !== 'closed');
  const attention = [...points].sort((a, b) => b.score - a.score).slice(0, 6);
  const isEmpty = targets.length === 0 && iocs.length === 0 && cases.length === 0;
  const hour = new Date().getHours();
  const greet = hour < 5 ? 'Late shift' : hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

  const unscanned = targets.filter((t) => t.verdict === 'unknown').length;
  const headline = isEmpty
    ? 'Nothing under watch yet.'
    : hot === 0 && unscanned > 0
      ? `${unscanned} ${unscanned === 1 ? 'target hasn’t' : 'targets haven’t'} been checked yet.`
      : hot === 0
      ? 'Everything under watch is running cool.'
      : `${hot} ${hot === 1 ? 'thing is' : 'things are'} running hot.`;

  return (
    <div className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8">
      {/* Hero */}
      <section className="relative overflow-hidden rounded-sheet border border-line bg-raised">
        <div className="dot-field pointer-events-none absolute inset-0 opacity-40 [mask-image:linear-gradient(to_bottom,black,transparent)]" />
        <div className="relative px-6 pt-7 pb-6 sm:px-9 sm:pt-9">
          <p className="text-sm text-ink-3">
            {greet}
            {user ? `, ${user.name.split(' ')[0]}` : ''}.
          </p>
          <motion.h1
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5 }}
            className="mt-2 max-w-3xl text-[34px] font-[750] text-ink sm:text-[48px]"
          >
            {headline}
          </motion.h1>

          <form
            className="mt-6 flex max-w-xl items-center gap-2 rounded-2xl border border-line bg-sunken p-1.5 pl-4 transition-[border,box-shadow] focus-within:border-accent focus-within:shadow-glow"
            onSubmit={(e) => {
              e.preventDefault();
              if (query.trim()) navigate('lookup', query.trim());
            }}
          >
            <Search className="size-[18px] text-ink-3" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Look up an IP, domain, URL, hash or CVE"
              aria-label="Look up an indicator"
              className="h-10 flex-1 bg-transparent text-[15px] outline-none placeholder:text-ink-3"
            />
            <Button type="submit" variant="primary" disabled={!query.trim()}>
              Look up
            </Button>
          </form>
        </div>

        <HeatStrip points={points} />
      </section>

      {isEmpty ? (
        <Onboarding aiReady={backend.ai} online={backend.online} onSamples={loadSamples} />
      ) : (
        <motion.div variants={stagger} initial="hidden" animate="show" className="mt-6 grid gap-5 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
          <motion.div variants={rise} className="min-w-0">
            <Panel>
              <PanelHeader
                title="Needs attention"
                hint="Highest scores across targets and indicators"
                action={
                  <Button size="sm" variant="ghost" onClick={() => navigate('targets')} iconRight={<ArrowUpRight className="size-4" />}>
                    All targets
                  </Button>
                }
              />
              <ul className="px-2 pb-2">
                {attention.map((p) => {
                  const sev = scoreToSeverity(p.score);
                  return (
                    <li key={p.id}>
                      <button onClick={p.go} className="flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-colors hover:bg-hover">
                        <span className="w-9 text-right font-display text-lg font-[750] tabular-nums" style={{ color: sevColor[sev] }}>
                          {Math.round(p.score)}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-mono text-[13.5px] text-ink">{p.label}</span>
                          <span className="text-xs text-ink-3">{p.kind === 'target' ? 'Target' : 'Indicator'}</span>
                        </span>
                        <HeatBar value={p.score} className="hidden w-28 sm:block" />
                      </button>
                    </li>
                  );
                })}
              </ul>
            </Panel>
          </motion.div>

          <motion.div variants={rise} className="grid min-w-0 grid-cols-1 content-start gap-5">
            <div className="grid grid-cols-3 gap-3">
              <Stat label="Targets" value={targets.length} onClick={() => navigate('targets')} />
              <Stat label="Indicators" value={iocs.length} onClick={() => navigate('indicators')} />
              <Stat label="Open cases" value={openCases.length} onClick={() => navigate('cases')} />
            </div>

            <Panel>
              <PanelHeader title="Open cases" action={<Button size="sm" variant="ghost" onClick={() => navigate('cases')}>View all</Button>} />
              {openCases.length === 0 ? (
                <p className="px-5 pb-5 text-sm text-ink-3">No open cases. Open one from any investigation result.</p>
              ) : (
                <ul className="px-2 pb-2">
                  {openCases.slice(0, 4).map((c) => (
                    <li key={c.id}>
                      <button onClick={() => navigate('cases', c.id)} className="flex w-full items-start gap-3 rounded-xl px-3 py-2.5 text-left hover:bg-hover">
                        <Briefcase className="mt-0.5 size-4 shrink-0 text-ink-3" />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium text-ink">{c.title}</span>
                          <span className="text-xs text-ink-3">
                            {c.caseNumber} · updated {relTime(c.updatedAt)}
                          </span>
                        </span>
                        <SeverityBadge severity={c.severity} />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel>
              <PanelHeader title="Recent activity" />
              <ul className="space-y-2.5 px-5 pb-5">
                {audit.slice(0, 5).map((a) => (
                  <li key={a.id} className="flex gap-3 text-[13.5px]">
                    <span className="mt-2 size-1.5 shrink-0 rounded-full bg-accent" />
                    <span className="min-w-0 flex-1 text-ink-2">{a.details}</span>
                    <span className="shrink-0 text-xs text-ink-3">{relTime(a.timestamp)}</span>
                  </li>
                ))}
                {audit.length === 0 && <li className="text-sm text-ink-3">Actions you take show up here.</li>}
              </ul>
            </Panel>
          </motion.div>

          {Object.keys(results).length > 0 && (
            <motion.div variants={rise} className="min-w-0 lg:col-span-2">
              <Panel>
                <PanelHeader title="Latest investigations" />
                <div className="grid gap-px overflow-hidden rounded-b-panel bg-line sm:grid-cols-2 lg:grid-cols-4">
                  {Object.values(results)
                    .sort((a, b) => b.finishedAt.localeCompare(a.finishedAt))
                    .slice(0, 4)
                    .map((r) => (
                      <button key={r.target} onClick={() => navigate('lookup', r.target)} className="bg-raised px-5 py-4 text-left hover:bg-hover">
                        <SeverityBadge severity={levelToSeverity(r.threatLevel)} label={`${r.score} · ${r.threatLevel.toLowerCase()}`} />
                        <span className="mt-2 block truncate font-mono text-[13.5px] text-ink">{r.target}</span>
                        <span className="text-xs text-ink-3">{relTime(r.finishedAt)}</span>
                      </button>
                    ))}
                </div>
              </Panel>
            </motion.div>
          )}
        </motion.div>
      )}
    </div>
  );
}

function Stat({ label, value, onClick }: { label: string; value: number; onClick: () => void }) {
  return (
    <button onClick={onClick} className="rounded-panel border border-line bg-raised px-4 py-3.5 text-left transition-colors hover:border-line-strong">
      <CountUp value={value} className="block font-display text-[28px] font-[750] leading-none text-ink" />
      <span className="mt-1.5 block text-[13px] text-ink-3">{label}</span>
    </button>
  );
}

/**
 * The signature element: every target and indicator as a tick on a
 * thermal band, placed by risk score. Cool on the left, hot on the right.
 */
function HeatStrip({ points }: { points: HeatPoint[] }) {
  const [hover, setHover] = useState<HeatPoint | null>(null);
  return (
    <div className="relative border-t border-line px-6 pt-5 pb-5 sm:px-9">
      <div className="mb-2 flex items-center justify-between text-xs text-ink-3">
        <span>Calm</span>
        <span className="text-ink-2">{hover ? `${hover.label} · ${Math.round(hover.score)}` : `${points.length} under watch`}</span>
        <span>Hot</span>
      </div>
      <div className="relative h-14">
        <motion.div
          className="thermal absolute inset-x-0 bottom-0 h-1.5 origin-left rounded-full"
          initial={{ scaleX: 0 }}
          animate={{ scaleX: 1 }}
          transition={{ duration: 1, ease: [0.2, 0.8, 0.2, 1] }}
        />
        <div className="thermal absolute inset-x-0 bottom-0 h-10 rounded-full opacity-[0.07] blur-xl" />
        {points.map((p, i) => {
          const sev = scoreToSeverity(p.score);
          const x = Math.max(0.5, Math.min(99.5, p.score));
          const h = 14 + (p.score / 100) * 30;
          return (
            <motion.button
              key={p.id}
              aria-label={`${p.label}, score ${Math.round(p.score)}`}
              onMouseEnter={() => setHover(p)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(p)}
              onBlur={() => setHover(null)}
              onClick={p.go}
              className="group absolute bottom-2.5 -translate-x-1/2 px-1"
              style={{ left: `${x}%` }}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.5 + i * 0.03, type: 'spring', stiffness: 300, damping: 20 }}
            >
              <span
                className={cn('block w-[3px] rounded-full transition-transform group-hover:scale-y-110', hover?.id === p.id && 'scale-y-110')}
                style={{ height: h, background: sevColor[sev], boxShadow: `0 0 12px ${sevColor[sev]}` }}
              />
            </motion.button>
          );
        })}
        {/* sweeping scanline: the one ambient motion on the page */}
        <div className="pointer-events-none absolute inset-y-0 left-0 w-1/4 overflow-hidden">
          <div
            className="h-full w-full bg-gradient-to-r from-transparent via-[color-mix(in_srgb,var(--accent)_12%,transparent)] to-transparent"
            style={{ animation: 'sweep 6s ease-in-out infinite' }}
          />
        </div>
      </div>
    </div>
  );
}

function Onboarding({ aiReady, online, onSamples }: { aiReady: boolean; online: boolean; onSamples: () => void }) {
  const steps = [
    {
      done: false,
      icon: <Search className="size-5" />,
      title: 'Investigate your first indicator',
      body: 'Paste anything suspicious into the copilot. You get a scored verdict with every source shown.',
      cta: 'Open copilot',
      go: () => navigate('copilot', undefined, { q: 'investigate 185.220.101.5' }),
    },
    {
      done: false,
      icon: <Crosshair className="size-5" />,
      title: 'Add the assets you watch',
      body: 'Paste a list of IPs, ranges and domains. Duplicates and typos are caught for you.',
      cta: 'Add targets',
      go: () => navigate('targets', undefined, { add: '1' }),
    },
    {
      done: aiReady,
      icon: <MessageSquareText className="size-5" />,
      title: 'Connect the AI model',
      body: online
        ? 'Add GEMINI_API_KEY to backend/.env for open-ended answers. Until then the local engine answers.'
        : 'Start the backend to unlock live connectors and the AI model. See the README for the two commands.',
      cta: 'Check connections',
      go: () => navigate('settings'),
    },
  ];
  return (
    <motion.div variants={stagger} initial="hidden" animate="show" className="mt-6 grid gap-4 md:grid-cols-3">
      {steps.map((s, i) => (
        <motion.div key={s.title} variants={rise}>
          <Panel className="flex h-full flex-col p-5">
            <div className="flex items-center justify-between">
              <span className={cn('flex size-10 items-center justify-center rounded-xl', s.done ? 'bg-safe/15 text-safe' : 'bg-accent-soft text-accent')}>
                {s.done ? <Check className="size-5" /> : s.icon}
              </span>
              <span className="text-xs text-ink-3">Step {i + 1} of 3</span>
            </div>
            <h3 className="mt-4 text-[17px] font-semibold text-ink">{s.title}</h3>
            <p className="mt-1 flex-1 text-sm text-ink-3">{s.body}</p>
            <Button className="mt-4 self-start" size="sm" variant={i === 0 ? 'primary' : 'secondary'} onClick={s.go}>
              {s.cta}
            </Button>
          </Panel>
        </motion.div>
      ))}
      <motion.div variants={rise} className="md:col-span-3">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-panel border border-dashed border-line-strong px-5 py-4">
          <div className="flex items-center gap-3">
            <Database className="size-5 text-ink-3" />
            <p className="text-sm text-ink-2">Want to look around first? Load a sample workspace with targets, indicators and two cases.</p>
          </div>
          <div className="flex items-center gap-3">
            <span className="flex items-center gap-2 text-xs text-ink-3">
              <StatusDot state={online ? 'ok' : 'off'} /> Backend {online ? 'connected' : 'offline'}
            </span>
            <Button size="sm" onClick={onSamples}>
              Load sample workspace
            </Button>
          </div>
        </div>
      </motion.div>
    </motion.div>
  );
}
