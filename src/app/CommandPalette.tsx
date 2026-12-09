import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion } from 'motion/react';
import { Activity, Briefcase, CornerDownLeft, Crosshair, Database, LogIn, MessageSquareText, Moon, Plus, Search, Telescope } from 'lucide-react';
import { ROUTES } from './routes';
import { navigate } from './router';
import { useStore } from '../state/store';
import { extractIndicators, refang } from '../utils/detector';
import { Kbd } from '../ui/primitives';
import { cn } from '../lib/cn';

interface Item {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: React.ReactNode;
  run: () => void;
  mono?: boolean;
}

export function CommandPalette({ open, onClose, onAuth, onActivity }: { open: boolean; onClose: () => void; onAuth: () => void; onActivity: () => void }) {
  const { targets, cases, theme, setTheme, user, loadSamples, setActiveTarget } = useStore();
  const [q, setQ] = useState('');
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);

  useEffect(() => {
    if (open) {
      setQ('');
      setIdx(0);
      setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open]);

  const items = useMemo<Item[]>(() => {
    const needle = q.trim().toLowerCase();
    const match = (...s: (string | undefined)[]) => !needle || s.some((x) => x?.toLowerCase().includes(needle));
    const out: Item[] = [];

    const ind = extractIndicators(q)[0];
    if (ind && ind.type !== 'email') {
      const v = refang(ind.value);
      out.push(
        { id: 'lk', group: 'Indicator', label: `Look up ${v}`, icon: <Telescope className="size-4" />, run: () => navigate('lookup', v), mono: true },
        { id: 'ask', group: 'Indicator', label: `Ask the copilot about ${v}`, icon: <MessageSquareText className="size-4" />, run: () => navigate('copilot', undefined, { q: `investigate ${v}` }), mono: true },
      );
    } else if (needle.length > 3) {
      out.push({ id: 'askq', group: 'Ask', label: `Ask the copilot: “${q.trim()}”`, icon: <MessageSquareText className="size-4" />, run: () => navigate('copilot', undefined, { q: q.trim() }) });
    }

    ROUTES.filter((r) => match(r.label, r.keywords)).forEach((r) => {
      const Icon = r.icon;
      out.push({ id: `go-${r.id}`, group: 'Go to', label: r.label, hint: r.shortcut ? `g ${r.shortcut}` : undefined, icon: <Icon className="size-4" />, run: () => navigate(r.id) });
    });

    const actions: Item[] = [
      { id: 'a-add', group: 'Actions', label: 'Add targets', icon: <Plus className="size-4" />, run: () => navigate('targets', undefined, { add: '1' }) },
      { id: 'a-case', group: 'Actions', label: 'Open a new case', icon: <Briefcase className="size-4" />, run: () => navigate('cases') },
      { id: 'a-theme', group: 'Actions', label: `Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`, icon: <Moon className="size-4" />, run: () => setTheme(theme === 'dark' ? 'light' : 'dark') },
      { id: 'a-act', group: 'Actions', label: 'Show activity log', icon: <Activity className="size-4" />, run: onActivity },
      { id: 'a-sample', group: 'Actions', label: 'Load sample workspace', icon: <Database className="size-4" />, run: loadSamples },
    ];
    if (!user) actions.push({ id: 'a-auth', group: 'Actions', label: 'Sign in', icon: <LogIn className="size-4" />, run: onAuth });
    out.push(...actions.filter((a) => match(a.label)));

    if (needle) {
      targets
        .filter((t) => match(t.value, t.label))
        .slice(0, 5)
        .forEach((t) =>
          out.push({
            id: `t-${t.id}`,
            group: 'Targets',
            label: t.value,
            hint: 'Scope',
            mono: true,
            icon: <Crosshair className="size-4" />,
            run: () => {
              setActiveTarget(t.id);
              navigate('targets', t.id);
            },
          }),
        );
      cases
        .filter((c) => match(c.title, c.caseNumber))
        .slice(0, 4)
        .forEach((c) => out.push({ id: `c-${c.id}`, group: 'Cases', label: `${c.caseNumber} ${c.title}`, icon: <Briefcase className="size-4" />, run: () => navigate('cases', c.id) }));
    }
    return out;
  }, [q, targets, cases, theme, user, setTheme, loadSamples, onAuth, onActivity, setActiveTarget]);

  useEffect(() => setIdx(0), [q]);
  useEffect(() => {
    listRef.current?.querySelector(`[data-idx="${idx}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [idx]);

  const choose = (i: Item | undefined) => {
    if (!i) return;
    onClose();
    i.run();
  };

  let lastGroup = '';

  return createPortal(
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-[60] flex items-start justify-center px-4 pt-[12vh]">
          <motion.div className="absolute inset-0 bg-[#05061a]/55 backdrop-blur-[2px]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={onClose} />
          <motion.div
            role="dialog"
            aria-label="Command palette"
            initial={{ opacity: 0, scale: 0.96, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: -6 }}
            transition={{ type: 'spring', stiffness: 520, damping: 38 }}
            className="relative w-full max-w-[620px] overflow-hidden rounded-sheet border border-line bg-raised shadow-float"
          >
            <div className="flex items-center gap-3 border-b border-line px-5">
              <Search className="size-5 text-ink-3" />
              <input
                ref={inputRef}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    setIdx((i) => Math.min(items.length - 1, i + 1));
                  } else if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    setIdx((i) => Math.max(0, i - 1));
                  } else if (e.key === 'Enter') {
                    e.preventDefault();
                    choose(items[idx]);
                  } else if (e.key === 'Escape') onClose();
                }}
                placeholder="Search screens, targets and cases, or paste an indicator"
                aria-label="Command"
                className="h-14 flex-1 bg-transparent text-[15px] outline-none placeholder:text-ink-3"
              />
              <Kbd>Esc</Kbd>
            </div>
            <ul ref={listRef} className="scroll-thin max-h-[52vh] overflow-y-auto p-2" role="listbox">
              {items.length === 0 && <li className="px-3 py-8 text-center text-sm text-ink-3">No matches.</li>}
              {items.map((it, i) => {
                const header = it.group !== lastGroup;
                lastGroup = it.group;
                return (
                  <React.Fragment key={it.id}>
                    {header && <li className="px-3 pt-2.5 pb-1 text-xs font-medium text-ink-3">{it.group}</li>}
                    <li role="option" aria-selected={i === idx} data-idx={i}>
                      <button
                        onMouseMove={() => setIdx(i)}
                        onClick={() => choose(it)}
                        className={cn('relative flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left text-[14px]', i === idx ? 'text-ink' : 'text-ink-2')}
                      >
                        {i === idx && <motion.span layoutId="palette-hi" className="absolute inset-0 rounded-xl bg-hover" transition={{ type: 'spring', stiffness: 700, damping: 45 }} />}
                        <span className={cn('relative', i === idx ? 'text-accent' : 'text-ink-3')}>{it.icon}</span>
                        <span className={cn('relative min-w-0 flex-1 truncate', it.mono && 'font-mono text-[13px]')}>{it.label}</span>
                        {it.hint && <span className="relative text-xs text-ink-3">{it.hint}</span>}
                        {i === idx && <CornerDownLeft className="relative size-3.5 text-ink-3" />}
                      </button>
                    </li>
                  </React.Fragment>
                );
              })}
            </ul>
          </motion.div>
        </div>
      )}
    </AnimatePresence>,
    document.body,
  );
}
