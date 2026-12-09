import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Bell,
  ChevronsLeft,
  ChevronsRight,
  CircleAlert,
  CircleCheck,
  Crosshair,
  Info,
  LogIn,
  LogOut,
  Menu,
  Moon,
  Search,
  Sun,
  X,
} from 'lucide-react';
import { ROUTES, routeById, type RouteDef } from './routes';
import { navigate, useRoute } from './router';
import { CipherMark } from './CipherMark';
import { CommandPalette } from './CommandPalette';
import { AuthDialog } from './AuthDialog';
import { useStore } from '../state/store';
import { Dialog } from '../ui/overlays';
import { Kbd, StatusDot } from '../ui/primitives';
import { cn } from '../lib/cn';
import { load, save } from '../lib/storage';
import { relTime } from '../lib/format';

export function Shell() {
  const route = useRoute();
  const current = routeById(route.screen);
  const [collapsed, setCollapsed] = useState(() => load('rail.collapsed', false));
  const [mobileNav, setMobileNav] = useState(false);
  const [palette, setPalette] = useState(false);
  const [auth, setAuth] = useState(false);
  const [activity, setActivity] = useState(false);
  const { theme, setTheme } = useStore();

  useEffect(() => save('rail.collapsed', collapsed), [collapsed]);
  useEffect(() => setMobileNav(false), [route.screen]);
  useEffect(() => {
    document.title = `${current.label} · Cipher AI`;
  }, [current.label]);

  // Global shortcuts: ⌘K palette, "g then x" to jump, "/" to search.
  useEffect(() => {
    let g = false;
    let gTimer: ReturnType<typeof setTimeout>;
    const onKey = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement)?.closest('input, textarea, select, [contenteditable]');
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((p) => !p);
        return;
      }
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === '/') {
        e.preventDefault();
        setPalette(true);
      } else if (e.key === 'g') {
        g = true;
        clearTimeout(gTimer);
        gTimer = setTimeout(() => (g = false), 900);
      } else if (g) {
        const r = ROUTES.find((x) => x.shortcut === e.key);
        if (r) navigate(r.id);
        g = false;
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const Screen = current.component;

  return (
    <div className="flex h-full overflow-hidden bg-bg text-ink">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[60] focus:rounded-lg focus:bg-accent focus:px-3 focus:py-2 focus:text-accent-ink">
        Skip to content
      </a>

      {/* Desktop rail */}
      <motion.aside
        animate={{ width: collapsed ? 76 : 244 }}
        transition={{ type: 'spring', stiffness: 420, damping: 40 }}
        className="hidden shrink-0 border-r border-line bg-sunken md:flex"
        data-print-hide
      >
        <Rail collapsed={collapsed} current={current.id} onAuth={() => setAuth(true)} onToggle={() => setCollapsed((c) => !c)} />
      </motion.aside>

      {/* Mobile drawer */}
      <AnimatePresence>
        {mobileNav && (
          <div className="fixed inset-0 z-40 md:hidden">
            <motion.div className="absolute inset-0 bg-[#05061a]/60" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setMobileNav(false)} />
            <motion.aside
              initial={{ x: -280 }}
              animate={{ x: 0 }}
              exit={{ x: -280 }}
              transition={{ type: 'spring', stiffness: 420, damping: 40 }}
              className="absolute inset-y-0 left-0 flex w-[264px] border-r border-line bg-sunken"
            >
              <Rail collapsed={false} current={current.id} onAuth={() => setAuth(true)} />
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          title={current.label}
          onMenu={() => setMobileNav(true)}
          onSearch={() => setPalette(true)}
          onActivity={() => setActivity(true)}
          theme={theme}
          onTheme={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
        />
        <main id="main" className={cn('relative min-h-0 flex-1', current.fullBleed ? 'overflow-hidden' : 'scroll-thin overflow-y-auto')}>
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={current.id}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.22, ease: [0.2, 0.8, 0.2, 1] }}
              className={cn(current.fullBleed && 'h-full')}
            >
              <Screen />
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <CommandPalette open={palette} onClose={() => setPalette(false)} onAuth={() => setAuth(true)} onActivity={() => setActivity(true)} />
      <AuthDialog open={auth} onClose={() => setAuth(false)} />
      <ActivityDrawer open={activity} onClose={() => setActivity(false)} />
      <Toaster />
    </div>
  );
}

/* --------------------------------------------------------------------- Rail */

function Rail({ collapsed, current, onAuth, onToggle }: { collapsed: boolean; current: string; onAuth: () => void; onToggle?: () => void }) {
  const { user, signOut, backend } = useStore();
  const groups = useMemo(() => {
    const m = new Map<string, RouteDef[]>();
    ROUTES.filter((r) => r.group !== 'System').forEach((r) => m.set(r.group, [...(m.get(r.group) ?? []), r]));
    return [...m.entries()];
  }, []);
  const settings = ROUTES.find((r) => r.id === 'settings')!;

  return (
    <nav className="flex w-full flex-col" aria-label="Main">
      <div className={cn('flex h-16 items-center gap-2.5 px-4', collapsed && 'justify-center px-0')}>
        <button onClick={() => navigate('overview')} className="flex items-center gap-2.5" aria-label="Cipher AI home">
          <CipherMark size={34} />
          {!collapsed && <span className="font-display text-[19px] font-[750] tracking-tight">Cipher</span>}
        </button>
      </div>

      <div className="scroll-thin flex-1 overflow-y-auto px-3 py-2">
        {groups.map(([group, items]) => (
          <div key={group} className="mb-4">
            {!collapsed ? <p className="px-3 pb-1.5 text-xs font-medium text-ink-3">{group}</p> : <div className="mx-auto mb-2 h-px w-6 bg-line" />}
            <ul className="space-y-0.5">
              {items.map((r) => (
                <NavItem key={r.id} r={r} active={current === r.id} collapsed={collapsed} />
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div className="space-y-1 border-t border-line px-3 py-3">
        <ul>
          <NavItem r={settings} active={current === 'settings'} collapsed={collapsed} />
        </ul>
        <button
          onClick={() => navigate('settings')}
          className={cn('flex w-full items-center gap-2.5 rounded-control px-3 py-2 text-left text-xs text-ink-3 hover:bg-hover', collapsed && 'justify-center px-0')}
          title={backend.online ? (backend.ai ? 'Backend and AI connected' : 'Backend connected, AI not configured') : 'Backend offline'}
        >
          <StatusDot state={!backend.checked ? 'busy' : backend.online ? (backend.ai ? 'ok' : 'warn') : 'off'} />
          {!collapsed && <span>{!backend.checked ? 'Connecting…' : backend.online ? (backend.ai ? 'Live, AI on' : 'Live, AI off') : 'Offline mode'}</span>}
        </button>
        {user ? (
          <div className={cn('flex items-center gap-2.5 rounded-control px-2 py-1.5', collapsed && 'justify-center px-0')}>
            <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-semibold text-accent">{user.avatarInitials}</span>
            {!collapsed && (
              <>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[13px] font-medium">{user.name}</span>
                  <span className="block truncate text-xs text-ink-3">{user.organization}</span>
                </span>
                <button onClick={signOut} aria-label="Sign out" title="Sign out" className="rounded-md p-1.5 text-ink-3 hover:bg-hover hover:text-ink">
                  <LogOut className="size-4" />
                </button>
              </>
            )}
          </div>
        ) : (
          <button
            onClick={onAuth}
            className={cn('flex w-full items-center gap-2.5 rounded-control px-3 py-2 text-[13.5px] font-medium text-ink-2 hover:bg-hover hover:text-ink', collapsed && 'justify-center px-0')}
          >
            <LogIn className="size-[18px]" />
            {!collapsed && 'Sign in'}
          </button>
        )}
        {onToggle && (
          <button
            onClick={onToggle}
            className={cn('flex w-full items-center gap-2.5 rounded-control px-3 py-2 text-xs text-ink-3 hover:bg-hover hover:text-ink', collapsed && 'justify-center px-0')}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <ChevronsRight className="size-4" /> : <ChevronsLeft className="size-4" />}
            {!collapsed && 'Collapse'}
          </button>
        )}
      </div>
    </nav>
  );
}

function NavItem({ r, active, collapsed }: { r: RouteDef; active: boolean; collapsed: boolean }) {
  const Icon = r.icon;
  return (
    <li>
      <a
        href={`#/${r.id}`}
        aria-current={active ? 'page' : undefined}
        title={collapsed ? r.label : undefined}
        className={cn(
          'relative flex h-10 items-center gap-3 rounded-control px-3 text-[14px] font-medium transition-colors',
          active ? 'text-ink' : 'text-ink-2 hover:bg-hover hover:text-ink',
          collapsed && 'justify-center px-0',
        )}
      >
        {active && (
          <motion.span
            layoutId="nav-active"
            className="absolute inset-0 rounded-control border border-line-strong bg-raised"
            transition={{ type: 'spring', stiffness: 500, damping: 40 }}
          >
            <span className="thermal absolute top-2 bottom-2 left-0 w-[3px] rounded-full" />
          </motion.span>
        )}
        <Icon className={cn('relative size-[18px] shrink-0', active && 'text-accent')} />
        {!collapsed && <span className="relative">{r.label}</span>}
      </a>
    </li>
  );
}

/* ------------------------------------------------------------------- Topbar */

function Topbar({
  title,
  onMenu,
  onSearch,
  onActivity,
  theme,
  onTheme,
}: {
  title: string;
  onMenu: () => void;
  onSearch: () => void;
  onActivity: () => void;
  theme: string;
  onTheme: () => void;
}) {
  const { activeTarget, targets, setActiveTarget, audit } = useStore();
  const [scopeOpen, setScopeOpen] = useState(false);
  const isMac = typeof navigator !== 'undefined' && /mac/i.test(navigator.platform);

  return (
    <header className="flex h-16 shrink-0 items-center gap-2 border-b border-line bg-bg/85 px-3 backdrop-blur sm:gap-3 sm:px-5" data-print-hide>
      <button onClick={onMenu} className="rounded-control p-2 text-ink-2 hover:bg-hover md:hidden" aria-label="Open navigation">
        <Menu className="size-5" />
      </button>
      <span className="sr-only">{title}</span>

      <button
        onClick={onSearch}
        className="ml-auto flex h-10 items-center gap-2.5 rounded-xl border border-line bg-raised px-3 text-sm text-ink-3 transition-colors hover:border-line-strong md:ml-0 md:w-[340px]"
      >
        <Search className="size-4" />
        <span className="hidden flex-1 text-left md:block">Search or jump to…</span>
        <span className="hidden items-center gap-1 md:flex">
          <Kbd>{isMac ? '⌘' : 'Ctrl'}</Kbd>
          <Kbd>K</Kbd>
        </span>
      </button>

      <div className="relative md:ml-auto">
        <button
          onClick={() => setScopeOpen((o) => !o)}
          aria-haspopup="listbox"
          aria-expanded={scopeOpen}
          className={cn(
            'flex h-10 max-w-[220px] items-center gap-2 rounded-chip border px-3 text-[13px] transition-colors',
            activeTarget ? 'border-accent/50 bg-accent-soft text-ink' : 'border-line text-ink-3 hover:border-line-strong',
          )}
        >
          <Crosshair className={cn('size-4 shrink-0', activeTarget && 'text-accent')} />
          <span className={cn('truncate', activeTarget && 'font-mono')}>{activeTarget ? activeTarget.value : 'No scope'}</span>
        </button>
        <AnimatePresence>
          {scopeOpen && (
            <>
              <div className="fixed inset-0 z-20" onClick={() => setScopeOpen(false)} />
              <motion.div
                initial={{ opacity: 0, y: -6, scale: 0.97 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -6, scale: 0.97 }}
                transition={{ duration: 0.14 }}
                className="absolute right-0 z-30 mt-2 w-72 origin-top-right rounded-xl border border-line bg-raised p-1.5 shadow-float"
              >
                <p className="px-2.5 pt-1.5 pb-2 text-xs text-ink-3">The copilot keeps your scoped target in context.</p>
                <ul className="scroll-thin max-h-72 overflow-y-auto">
                  {targets.length === 0 && <li className="px-2.5 py-2 text-sm text-ink-3">No targets yet.</li>}
                  {targets.map((t) => (
                    <li key={t.id}>
                      <button
                        onClick={() => {
                          setActiveTarget(t.id);
                          setScopeOpen(false);
                        }}
                        className={cn('flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left hover:bg-hover', activeTarget?.id === t.id && 'bg-hover')}
                      >
                        <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{t.value}</span>
                        <span className="text-xs text-ink-3">{t.type.toUpperCase()}</span>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="mt-1 flex gap-1 border-t border-line pt-1.5">
                  {activeTarget && (
                    <button onClick={() => { setActiveTarget(null); setScopeOpen(false); }} className="flex-1 rounded-lg px-2.5 py-2 text-left text-[13px] text-ink-2 hover:bg-hover">
                      Clear scope
                    </button>
                  )}
                  <button onClick={() => { setScopeOpen(false); navigate('targets', undefined, { add: '1' }); }} className="flex-1 rounded-lg px-2.5 py-2 text-left text-[13px] text-accent hover:bg-hover">
                    Add targets
                  </button>
                </div>
              </motion.div>
            </>
          )}
        </AnimatePresence>
      </div>

      <button onClick={onTheme} className="rounded-control p-2.5 text-ink-2 hover:bg-hover hover:text-ink" aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
        <AnimatePresence mode="wait" initial={false}>
          <motion.span key={theme} initial={{ rotate: -90, opacity: 0 }} animate={{ rotate: 0, opacity: 1 }} exit={{ rotate: 90, opacity: 0 }} className="block">
            {theme === 'dark' ? <Moon className="size-[18px]" /> : <Sun className="size-[18px]" />}
          </motion.span>
        </AnimatePresence>
      </button>
      <button onClick={onActivity} className="relative rounded-control p-2.5 text-ink-2 hover:bg-hover hover:text-ink" aria-label="Activity log">
        <Bell className="size-[18px]" />
        {audit.length > 0 && <span className="absolute top-2 right-2 size-2 rounded-full bg-critical" />}
      </button>
    </header>
  );
}

/* ------------------------------------------------------------ Activity log */

function ActivityDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { audit } = useStore();
  const [q, setQ] = useState('');
  const list = audit.filter((a) => !q || a.details.toLowerCase().includes(q.toLowerCase()) || a.event.toLowerCase().includes(q.toLowerCase()));
  return (
    <Dialog open={open} onClose={onClose} side title="Activity" description="Everything done in this workspace, newest first.">
      <input
        value={q}
        onChange={(e) => setQ(e.target.value)}
        placeholder="Filter activity"
        className="mb-4 h-10 w-full rounded-control border border-line bg-sunken px-3 text-sm outline-none focus:border-accent"
      />
      {list.length === 0 ? (
        <p className="text-sm text-ink-3">Nothing yet.</p>
      ) : (
        <ol className="relative space-y-4 border-l border-line pl-5">
          {list.slice(0, 200).map((a) => (
            <li key={a.id} className="relative">
              <span className="absolute top-1.5 -left-[24.5px] size-2 rounded-full bg-accent" />
              <p className="text-[14px] text-ink">{a.details}</p>
              <p className="text-xs text-ink-3">
                {a.actor} · {relTime(a.timestamp)}
              </p>
            </li>
          ))}
        </ol>
      )}
    </Dialog>
  );
}

/* ------------------------------------------------------------------ Toaster */

function Toaster() {
  const { toasts, dismissToast } = useStore();
  return (
    <div className="pointer-events-none fixed right-4 bottom-4 z-[70] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2" aria-live="polite" data-print-hide>
      <AnimatePresence initial={false}>
        {toasts.map((t) => (
          <motion.div
            key={t.id}
            layout
            initial={{ opacity: 0, y: 16, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, x: 40, transition: { duration: 0.16 } }}
            transition={{ type: 'spring', stiffness: 500, damping: 36 }}
            className="pointer-events-auto flex items-start gap-3 rounded-xl border border-line bg-raised px-4 py-3 shadow-float"
          >
            {t.tone === 'error' ? (
              <CircleAlert className="mt-0.5 size-[18px] shrink-0 text-high" />
            ) : t.tone === 'info' ? (
              <Info className="mt-0.5 size-[18px] shrink-0 text-accent" />
            ) : (
              <CircleCheck className="mt-0.5 size-[18px] shrink-0 text-safe" />
            )}
            <p className="flex-1 text-[13.5px] text-ink">{t.message}</p>
            {t.action && (
              <button
                onClick={() => {
                  t.action!.run();
                  dismissToast(t.id);
                }}
                className="shrink-0 text-[13px] font-semibold text-accent hover:underline"
              >
                {t.action.label}
              </button>
            )}
            <button onClick={() => dismissToast(t.id)} aria-label="Dismiss" className="shrink-0 text-ink-3 hover:text-ink">
              <X className="size-4" />
            </button>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}
