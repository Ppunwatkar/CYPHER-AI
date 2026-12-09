import React, { useState } from 'react';
import { motion } from 'motion/react';
import { Moon, RefreshCw, Sun, Trash2 } from 'lucide-react';
import { useStore } from '../../state/store';
import { Button, PageHeader, Panel, PanelHeader, StatusDot, Tag } from '../../ui/primitives';
import { cn } from '../../lib/cn';

export function SettingsScreen() {
  const { theme, setTheme, backend, refreshBackend, loadSamples, resetWorkspace, user, targets, iocs, cases, docs } = useStore();
  const [checking, setChecking] = useState(false);
  const [confirm, setConfirm] = useState(false);

  return (
    <div className="mx-auto w-full max-w-[920px] px-4 py-6 sm:px-8 sm:py-8">
      <PageHeader title="Settings" description="Appearance, connections and the data stored on this device." />

      <div className="space-y-5">
        <Panel>
          <PanelHeader title="Appearance" />
          <div className="grid gap-3 px-5 pb-5 sm:grid-cols-2">
            {(['dark', 'light'] as const).map((t) => (
              <button
                key={t}
                onClick={() => setTheme(t)}
                aria-pressed={theme === t}
                className={cn('flex items-center gap-3 rounded-xl border px-4 py-3 text-left transition-colors', theme === t ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}
              >
                {t === 'dark' ? <Moon className="size-5 text-accent" /> : <Sun className="size-5 text-critical" />}
                <span>
                  <span className="block text-sm font-semibold capitalize">{t}</span>
                  <span className="text-xs text-ink-3">{t === 'dark' ? 'Easier on the eyes on night shift' : 'Better in bright rooms and for printing'}</span>
                </span>
              </button>
            ))}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Connections"
            hint={backend.online ? 'The backend is running. Add API keys to backend/.env and restart it to enable more sources.' : 'The backend is not reachable. Start it to use live connectors, sign-in and the AI model.'}
            action={
              <Button
                size="sm"
                variant="ghost"
                loading={checking}
                icon={<RefreshCw className="size-4" />}
                onClick={async () => {
                  setChecking(true);
                  await refreshBackend();
                  setChecking(false);
                }}
              >
                Check again
              </Button>
            }
          />
          <ul className="divide-y divide-line border-t border-line">
            <Row name="Backend API" note={backend.online ? 'http://localhost:8000' : 'cd backend && uvicorn app.main:app --port 8000'} state={backend.online ? 'ok' : 'off'} label={backend.online ? 'Connected' : 'Offline'} />
            {backend.connectors.map((c, i) => (
              <motion.li key={c.name} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: i * 0.04 }}>
                <RowInner
                  name={c.name}
                  note={`${c.kind} · ${c.note}`}
                  state={c.state === 'ready' ? 'ok' : c.state === 'disabled' ? 'off' : 'warn'}
                  label={c.state === 'ready' ? 'Ready' : c.state === 'disabled' ? 'Disabled' : 'Needs a key'}
                />
              </motion.li>
            ))}
          </ul>
        </Panel>

        <Panel>
          <PanelHeader title="Account" />
          <div className="px-5 pb-5 text-sm text-ink-2">
            {user ? (
              <p>
                Signed in as <strong className="text-ink">{user.email}</strong> ({user.organization}). Targets sync to the server.
              </p>
            ) : (
              <p>You're working locally. Sign in to sync targets with your team's server.</p>
            )}
          </div>
        </Panel>

        <Panel>
          <PanelHeader title="Data on this device" hint="Stored in your browser. Clearing it doesn't touch the server." />
          <div className="flex flex-wrap gap-2 px-5">
            <Tag>{targets.length} targets</Tag>
            <Tag>{iocs.length} indicators</Tag>
            <Tag>{cases.length} cases</Tag>
            <Tag>{docs.length} documents</Tag>
          </div>
          <div className="flex flex-wrap items-center gap-2 px-5 pt-4 pb-5">
            <Button size="sm" onClick={loadSamples}>Load sample workspace</Button>
            {confirm ? (
              <>
                <span className="text-sm text-ink-2">This removes everything stored here.</span>
                <Button size="sm" variant="danger" onClick={() => { resetWorkspace(); setConfirm(false); }}>Clear workspace</Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirm(false)}>Keep it</Button>
              </>
            ) : (
              <Button size="sm" variant="ghost" icon={<Trash2 className="size-4" />} onClick={() => setConfirm(true)}>
                Clear workspace
              </Button>
            )}
          </div>
        </Panel>
      </div>
    </div>
  );
}

function RowInner({ name, note, state, label }: { name: string; note: string; state: 'ok' | 'warn' | 'off'; label: string }) {
  return (
    <div className="flex items-center gap-3 px-5 py-3">
      <StatusDot state={state} />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-ink">{name}</p>
        <p className={cn("truncate text-xs text-ink-3", /^(cd |http)/.test(note) && "font-mono")}>{note}</p>
      </div>
      <span className={cn('text-xs font-medium', state === 'ok' ? 'text-safe' : state === 'warn' ? 'text-critical' : 'text-ink-3')}>{label}</span>
    </div>
  );
}

function Row(props: { name: string; note: string; state: 'ok' | 'warn' | 'off'; label: string }) {
  return (
    <li>
      <RowInner {...props} />
    </li>
  );
}
