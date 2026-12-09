import React, { forwardRef, useState } from 'react';
import { motion, type HTMLMotionProps } from 'motion/react';
import { Check, Copy, Loader2 } from 'lucide-react';
import { cn } from '../lib/cn';
import { sevColor, type Severity } from '../lib/format';

/* ------------------------------------------------------------------ Button */

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
type ButtonSize = 'sm' | 'md' | 'lg';

export interface ButtonProps extends Omit<HTMLMotionProps<'button'>, 'children'> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: React.ReactNode;
  iconRight?: React.ReactNode;
  loading?: boolean;
  children?: React.ReactNode;
}

const variants: Record<ButtonVariant, string> = {
  primary:
    'bg-accent text-accent-ink hover:brightness-110 shadow-[0_6px_20px_-8px_var(--accent)] font-semibold',
  secondary: 'bg-raised text-ink border border-line hover:border-line-strong hover:bg-hover',
  ghost: 'text-ink-2 hover:text-ink hover:bg-hover',
  danger: 'bg-high/12 text-high border border-high/30 hover:bg-high/20',
};
const sizes: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-[13px] gap-1.5 rounded-[9px]',
  md: 'h-10 px-4 text-sm gap-2 rounded-control',
  lg: 'h-12 px-5 text-[15px] gap-2.5 rounded-xl',
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'secondary', size = 'md', icon, iconRight, loading, className, children, disabled, ...rest },
  ref,
) {
  return (
    <motion.button
      ref={ref}
      whileTap={{ scale: disabled ? 1 : 0.97 }}
      disabled={disabled || loading}
      className={cn(
        'inline-flex items-center justify-center whitespace-nowrap transition-[background,border,color,filter] duration-150 disabled:opacity-50 select-none',
        variants[variant],
        sizes[size],
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className="size-4 animate-spin" /> : icon}
      {children}
      {iconRight}
    </motion.button>
  );
});

export function IconButton({
  label,
  className,
  children,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return (
    <button
      aria-label={label}
      title={label}
      className={cn(
        'inline-flex size-9 items-center justify-center rounded-control text-ink-2 transition-colors hover:bg-hover hover:text-ink',
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

/* ------------------------------------------------------------------ Badges */

export function SeverityBadge({ severity, label }: { severity: Severity; label?: string }) {
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-chip px-2 py-0.5 text-xs font-semibold capitalize"
      style={{ color: sevColor[severity], background: `color-mix(in srgb, ${sevColor[severity]} 14%, transparent)` }}
    >
      <span className="size-1.5 rounded-full" style={{ background: sevColor[severity] }} />
      {label ?? severity}
    </span>
  );
}

export function Tag({ children, tone = 'neutral' }: { children: React.ReactNode; tone?: 'neutral' | 'accent' | 'safe' }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-chip px-2 py-0.5 text-xs font-medium',
        tone === 'neutral' && 'bg-sunken text-ink-2 border border-line',
        tone === 'accent' && 'bg-accent-soft text-accent',
        tone === 'safe' && 'bg-safe/12 text-safe',
      )}
    >
      {children}
    </span>
  );
}

export function StatusDot({ state }: { state: 'ok' | 'warn' | 'off' | 'busy' }) {
  const color = { ok: 'var(--safe)', warn: 'var(--sev-critical)', off: 'var(--ink-3)', busy: 'var(--accent)' }[state];
  return (
    <span className="relative inline-flex size-2">
      {(state === 'ok' || state === 'busy') && (
        <span className="absolute inset-0 animate-ping rounded-full opacity-60" style={{ background: color }} />
      )}
      <span className="relative inline-flex size-2 rounded-full" style={{ background: color }} />
    </span>
  );
}

/* -------------------------------------------------------- Indicator value */

export function Indicator({ value, className, copy = true }: { value: string; className?: string; copy?: boolean }) {
  const [done, setDone] = useState(false);
  return (
    <span className={cn('group inline-flex min-w-0 items-center gap-1.5', className)}>
      <span className="truncate font-mono text-[13px] text-ink">{value}</span>
      {copy && (
        <button
          aria-label={`Copy ${value}`}
          onClick={(e) => {
            e.stopPropagation();
            navigator.clipboard?.writeText(value);
            setDone(true);
            setTimeout(() => setDone(false), 1400);
          }}
          className="shrink-0 rounded p-0.5 text-ink-3 opacity-0 transition-opacity hover:text-ink group-hover:opacity-100 focus-visible:opacity-100"
        >
          {done ? <Check className="size-3.5 text-safe" /> : <Copy className="size-3.5" />}
        </button>
      )}
    </span>
  );
}

/* ------------------------------------------------------------------ Panel */

export function Panel({
  className,
  children,
  ...rest
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn('rounded-panel border border-line bg-raised', className)} {...rest}>
      {children}
    </div>
  );
}

export function PanelHeader({
  title,
  hint,
  action,
}: {
  title: React.ReactNode;
  hint?: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
      <div className="min-w-0">
        <h3 className="text-[15px] font-semibold text-ink">{title}</h3>
        {hint && <p className="mt-0.5 text-[13px] text-ink-3">{hint}</p>}
      </div>
      {action}
    </div>
  );
}

/* ------------------------------------------------------------------ Forms */

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: string;
  error?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-[13px] font-medium text-ink-2">{label}</span>
      {children}
      {error ? (
        <span className="mt-1.5 block text-xs text-high">{error}</span>
      ) : hint ? (
        <span className="mt-1.5 block text-xs text-ink-3">{hint}</span>
      ) : null}
    </label>
  );
}

const controlBase =
  'w-full rounded-control border border-line bg-sunken px-3 text-sm text-ink placeholder:text-ink-3 transition-[border,box-shadow] outline-none focus:border-accent focus:shadow-[0_0_0_3px_var(--accent-soft)]';

export const Input = forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className, ...rest },
  ref,
) {
  return <input ref={ref} className={cn(controlBase, 'h-10', className)} {...rest} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...rest }, ref) {
    return <textarea ref={ref} className={cn(controlBase, 'py-2.5 leading-relaxed', className)} {...rest} />;
  },
);

export function Select({ className, children, ...rest }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cn(controlBase, 'h-10 appearance-none pr-8', className)} {...rest}>
      {children}
    </select>
  );
}

/* -------------------------------------------------------------- Segmented */

export function Segmented<T extends string>({
  value,
  onChange,
  options,
  id,
}: {
  value: T;
  onChange: (v: NoInfer<T>) => void;
  options: { value: NoInfer<T>; label: string; count?: number }[];
  id: string;
}) {
  return (
    <div role="tablist" className="inline-flex rounded-xl border border-line bg-sunken p-1">
      {options.map((o) => {
        const active = o.value === value;
        return (
          <button
            key={o.value}
            role="tab"
            aria-selected={active}
            onClick={() => onChange(o.value)}
            className={cn(
              'relative h-8 rounded-[9px] px-3 text-[13px] font-medium transition-colors',
              active ? 'text-ink' : 'text-ink-3 hover:text-ink-2',
            )}
          >
            {active && (
              <motion.span
                layoutId={`seg-${id}`}
                className="absolute inset-0 rounded-[9px] border border-line-strong bg-raised"
                transition={{ type: 'spring', stiffness: 500, damping: 38 }}
              />
            )}
            <span className="relative">
              {o.label}
              {o.count !== undefined && <span className="ml-1.5 text-ink-3">{o.count}</span>}
            </span>
          </button>
        );
      })}
    </div>
  );
}

/* ----------------------------------------------------------- Empty states */

export function EmptyState({
  icon,
  title,
  body,
  actions,
  className,
}: {
  icon: React.ReactNode;
  title: string;
  body: string;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      className={cn(
        'dot-field relative flex flex-col items-center justify-center rounded-panel border border-dashed border-line-strong px-6 py-14 text-center',
        className,
      )}
    >
      <div className="mb-4 flex size-14 items-center justify-center rounded-2xl border border-line bg-raised text-accent shadow-float">
        {icon}
      </div>
      <h3 className="text-lg font-semibold text-ink">{title}</h3>
      <p className="mt-1.5 max-w-sm text-sm text-ink-3">{body}</p>
      {actions && <div className="mt-5 flex flex-wrap justify-center gap-2">{actions}</div>}
    </motion.div>
  );
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded-md border border-line-strong bg-sunken px-1 font-mono text-[11px] text-ink-3">
      {children}
    </kbd>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('shimmer rounded-md', className)} />;
}

/* -------------------------------------------------------------- Page head */

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[28px] font-[650] text-ink sm:text-[32px]">{title}</h1>
        {description && <p className="mt-1.5 max-w-2xl text-[15px] text-ink-3">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/* Stagger container + item for list entrances. */
export const stagger = {
  hidden: {},
  show: { transition: { staggerChildren: 0.04 } },
};
export const rise = {
  hidden: { opacity: 0, y: 10 },
  show: { opacity: 1, y: 0, transition: { type: 'spring', stiffness: 380, damping: 32 } },
} as const;
