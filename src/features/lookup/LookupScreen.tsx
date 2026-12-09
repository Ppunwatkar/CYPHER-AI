import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { History, RefreshCw, Search, Telescope } from 'lucide-react';
import { useStore } from '../../state/store';
import { navigate, useRoute } from '../../app/router';
import { investigateTarget } from '../../services/intelService';
import { refang } from '../../utils/detector';
import { Button, EmptyState, PageHeader, Panel, SeverityBadge } from '../../ui/primitives';
import { EvidenceReport, InvestigationProgress } from '../intel/EvidenceReport';
import { levelToSeverity, relTime } from '../../lib/format';
import { cn } from '../../lib/cn';
import type { InvestigationResult } from '../../types';

export function LookupScreen() {
  const { param } = useRoute();
  const { results, recordResult, backend } = useStore();
  const [query, setQuery] = useState(param ?? '');
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const inflight = useRef<string | null>(null);

  const current: InvestigationResult | undefined = param ? results[param.toLowerCase()] : undefined;

  const run = async (value: string, force = false) => {
    const v = refang(value.trim());
    if (!v) return;
    if (!force && results[v.toLowerCase()]) {
      navigate('lookup', v);
      return;
    }
    if (inflight.current === v) return;
    inflight.current = v;
    navigate('lookup', v);
    setError(null);
    setRunning(v);
    try {
      const r = await investigateTarget(v, backend.online);
      recordResult(r);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Lookup failed.');
    } finally {
      inflight.current = null;
      setRunning(null);
    }
  };

  // Arriving with #/lookup/<value> and no result yet: run it.
  useEffect(() => {
    if (param) setQuery(param);
    if (param && !results[param.toLowerCase()] && backend.checked) run(param);
  }, [param, backend.checked]); // eslint-disable-line react-hooks/exhaustive-deps

  const history = Object.values(results).sort((a, b) => b.finishedAt.localeCompare(a.finishedAt));

  return (
    <div className="mx-auto w-full max-w-[1240px] px-4 py-6 sm:px-8 sm:py-8">
      <PageHeader
        title="Lookup"
        description="Check one indicator against every connected source. Results are saved so you can come back to them."
      />

      <form
        onSubmit={(e) => {
          e.preventDefault();
          run(query, true);
        }}
        className="mb-6 flex items-center gap-2 rounded-2xl border border-line bg-raised p-1.5 pl-4 shadow-float transition-[border,box-shadow] focus-within:border-accent focus-within:shadow-glow"
      >
        <Search className="size-[18px] text-ink-3" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="185.220.101.5, example.com, CVE-2024-3400, a SHA-256…"
          aria-label="Indicator to look up"
          className="h-11 flex-1 bg-transparent font-mono text-[14px] outline-none placeholder:font-sans placeholder:text-ink-3"
        />
        <Button type="submit" variant="primary" size="lg" disabled={!query.trim() || !!running} loading={!!running}>
          Look up
        </Button>
      </form>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div className="min-w-0">
          <AnimatePresence mode="wait">
            {running ? (
              <motion.div key="run" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                <Panel className="p-6">
                  <p className="mb-4 text-[15px] text-ink">
                    Looking up <span className="font-mono">{running}</span>
                  </p>
                  <InvestigationProgress target={running} />
                </Panel>
              </motion.div>
            ) : error ? (
              <motion.div key="err" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
                <Panel className="p-6">
                  <p className="font-semibold text-high">{error}</p>
                  <p className="mt-1 text-sm text-ink-3">Check the value and try again. Ranges need to be looked up one address at a time.</p>
                </Panel>
              </motion.div>
            ) : current ? (
              <motion.div key={current.target + current.finishedAt} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}>
                <Panel className="p-6">
                  <div className="mb-4 flex justify-end">
                    <Button size="sm" variant="ghost" icon={<RefreshCw className="size-4" />} onClick={() => run(current.target, true)}>
                      Run again
                    </Button>
                  </div>
                  <EvidenceReport result={current} onAsk={(q) => navigate('copilot', undefined, { q })} />
                </Panel>
              </motion.div>
            ) : (
              <motion.div key="empty" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
                <EmptyState
                  icon={<Telescope className="size-6" />}
                  title="Look something up"
                  body="IPs, domains, URLs, file hashes and CVE IDs all work. Defanged values like 1.2.3[.]4 are cleaned up for you."
                  actions={
                    <>
                      <Button size="sm" onClick={() => run('185.220.101.5')}>Try 185.220.101.5</Button>
                      <Button size="sm" variant="ghost" onClick={() => run('CVE-2024-3400')}>Try CVE-2024-3400</Button>
                    </>
                  }
                />
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        <aside>
          <Panel>
            <div className="flex items-center gap-2 px-5 pt-4 pb-2">
              <History className="size-4 text-ink-3" />
              <h3 className="text-[15px] font-semibold">History</h3>
            </div>
            {history.length === 0 ? (
              <p className="px-5 pb-5 text-sm text-ink-3">Your lookups will be listed here.</p>
            ) : (
              <ul className="scroll-thin max-h-[60vh] overflow-y-auto px-2 pb-2">
                {history.map((r) => (
                  <li key={r.target}>
                    <button
                      onClick={() => navigate('lookup', r.target)}
                      className={cn(
                        'flex w-full items-center gap-2 rounded-xl px-3 py-2 text-left transition-colors hover:bg-hover',
                        current?.target === r.target && 'bg-hover',
                      )}
                    >
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-[13px] text-ink">{r.target}</span>
                        <span className="text-xs text-ink-3">{relTime(r.finishedAt)}</span>
                      </span>
                      <SeverityBadge severity={levelToSeverity(r.threatLevel)} label={String(r.score)} />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </aside>
      </div>
    </div>
  );
}
