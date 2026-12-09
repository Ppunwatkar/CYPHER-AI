import React, { useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { CircleAlert, CircleCheck, Copy as Dup } from 'lucide-react';
import { Dialog } from '../../ui/overlays';
import { Button, Field, Select, Textarea } from '../../ui/primitives';
import { makeTarget, parseTargets } from '../../lib/targets';
import { useStore } from '../../state/store';
import type { SecurityTarget } from '../../types';

const ENVIRONMENTS: { value: SecurityTarget['environment']; label: string }[] = [
  { value: 'external_threat', label: 'External (not ours)' },
  { value: 'production', label: 'Production' },
  { value: 'staging', label: 'Staging' },
  { value: 'dmz', label: 'DMZ' },
  { value: 'internal_mesh', label: 'Internal network' },
];

export function AddTargetsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { targets, addTargets, toast } = useStore();
  const [text, setText] = useState('');
  const [env, setEnv] = useState<SecurityTarget['environment']>('external_threat');
  const [priority, setPriority] = useState<SecurityTarget['priority']>('medium');
  const [label, setLabel] = useState('');
  const [saving, setSaving] = useState(false);

  const parsed = useMemo(() => parseTargets(text), [text]);
  const existing = useMemo(() => new Set(targets.map((t) => t.value.toLowerCase())), [targets]);
  const ready = parsed.filter((p) => p.valid && !existing.has(p.value.toLowerCase()));

  const submit = async () => {
    if (!ready.length) return;
    setSaving(true);
    await addTargets(
      ready.map((p) =>
        makeTarget(p, {
          environment: env,
          priority,
          label: ready.length === 1 && label.trim() ? label.trim() : p.value,
          tags: env === 'external_threat' ? ['external'] : [],
        }),
      ),
    );
    setSaving(false);
    toast(ready.length === 1 ? `Added ${ready[0].value}` : `Added ${ready.length} targets`);
    setText('');
    setLabel('');
    onClose();
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Add targets"
      description="One per line, or separated by commas. Defanged values are cleaned up."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" onClick={submit} disabled={!ready.length} loading={saving}>
            {ready.length > 1 ? `Add ${ready.length} targets` : 'Add target'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Targets" hint="IPv4, IPv6, CIDR ranges, domains and URLs">
          <Textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={5}
            placeholder={'185.220.101.5\n10.0.4.0/24\nupdate-svc.example[.]net'}
            className="font-mono text-[13px]"
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) submit();
            }}
          />
        </Field>

        <AnimatePresence initial={false}>
          {parsed.length > 0 && (
            <motion.ul
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              className="scroll-thin max-h-48 space-y-1 overflow-y-auto rounded-xl border border-line bg-sunken p-2"
            >
              {parsed.map((p) => {
                const dup = existing.has(p.value.toLowerCase());
                return (
                  <motion.li layout key={p.raw} initial={{ opacity: 0, x: -4 }} animate={{ opacity: 1, x: 0 }} className="flex items-center gap-2 px-1.5 py-1 text-[13px]">
                    {!p.valid ? (
                      <CircleAlert className="size-4 shrink-0 text-high" />
                    ) : dup ? (
                      <Dup className="size-4 shrink-0 text-ink-3" />
                    ) : (
                      <CircleCheck className="size-4 shrink-0 text-safe" />
                    )}
                    <span className="truncate font-mono text-ink">{p.value}</span>
                    <span className="ml-auto shrink-0 text-xs text-ink-3">
                      {!p.valid ? p.message : dup ? 'Already added' : p.type.toUpperCase()}
                    </span>
                  </motion.li>
                );
              })}
            </motion.ul>
          )}
        </AnimatePresence>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Where it lives">
            <Select value={env} onChange={(e) => setEnv(e.target.value as SecurityTarget['environment'])}>
              {ENVIRONMENTS.map((e) => (
                <option key={e.value} value={e.value}>
                  {e.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Priority">
            <Select value={priority} onChange={(e) => setPriority(e.target.value as SecurityTarget['priority'])}>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </Select>
          </Field>
        </div>
        {ready.length === 1 && (
          <Field label="Name (optional)" hint="A friendly name, like “Payments API gateway”">
            <input
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="h-10 w-full rounded-control border border-line bg-sunken px-3 text-sm outline-none focus:border-accent"
            />
          </Field>
        )}
      </div>
    </Dialog>
  );
}
