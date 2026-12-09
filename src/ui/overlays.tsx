import React, { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, animate, useMotionValue, useTransform } from 'motion/react';
import { X } from 'lucide-react';
import { cn } from '../lib/cn';
import { scoreToSeverity, sevColor } from '../lib/format';

/* ------------------------------------------------------------------ Dialog */

export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = 'md',
  side = false,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  size?: 'sm' | 'md' | 'lg';
  /** Slide in from the right as a sheet instead of a centered dialog. */
  side?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    const t = setTimeout(() => {
      const first = ref.current?.querySelector<HTMLElement>('input, textarea, select, button[data-autofocus]');
      first?.focus();
    }, 60);
    return () => {
      window.removeEventListener('keydown', onKey);
      clearTimeout(t);
      prev?.focus?.();
    };
  }, [open, onClose]);

  const width = { sm: 'max-w-md', md: 'max-w-xl', lg: 'max-w-3xl' }[size];

  return createPortal(
    <AnimatePresence>
      {open && (
        <div className={cn('fixed inset-0 z-50 flex', side ? 'justify-end' : 'items-end justify-center sm:items-center sm:p-6')}>
          <motion.div
            className="absolute inset-0 bg-[#05061a]/60 backdrop-blur-[3px]"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
          />
          <motion.div
            ref={ref}
            role="dialog"
            aria-modal="true"
            aria-label={title}
            initial={side ? { x: 40, opacity: 0 } : { y: 24, opacity: 0, scale: 0.98 }}
            animate={side ? { x: 0, opacity: 1 } : { y: 0, opacity: 1, scale: 1 }}
            exit={side ? { x: 40, opacity: 0 } : { y: 16, opacity: 0, scale: 0.98 }}
            transition={{ type: 'spring', stiffness: 420, damping: 36 }}
            className={cn(
              'relative flex max-h-[92vh] w-full flex-col border border-line bg-raised shadow-float',
              side ? 'h-full max-h-none max-w-lg rounded-l-sheet' : cn(width, 'rounded-t-sheet sm:rounded-sheet'),
            )}
          >
            <div className="flex items-start justify-between gap-4 border-b border-line px-6 pt-5 pb-4">
              <div>
                <h2 className="text-xl font-[650] text-ink">{title}</h2>
                {description && <p className="mt-1 text-sm text-ink-3">{description}</p>}
              </div>
              <button
                onClick={onClose}
                aria-label="Close"
                className="-mr-2 rounded-control p-2 text-ink-3 transition-colors hover:bg-hover hover:text-ink"
              >
                <X className="size-5" />
              </button>
            </div>
            <div className="scroll-thin flex-1 overflow-y-auto px-6 py-5">{children}</div>
            {footer && <div className="flex flex-wrap justify-end gap-2 border-t border-line px-6 py-4">{footer}</div>}
          </motion.div>
        </div>
      )}
    </AnimatePresence>,
    document.body,
  );
}

/* --------------------------------------------------------------- ScoreDial */

/** Circular threat gauge. The arc fills with the thermal gradient and counts up on mount. */
export function ScoreDial({ score, size = 112, label = 'risk' }: { score: number; size?: number; label?: string }) {
  const r = size / 2 - 9;
  const c = 2 * Math.PI * r;
  const mv = useMotionValue(0);
  const offset = useTransform(mv, (v) => c - (v / 100) * c);
  const text = useTransform(mv, (v) => Math.round(v).toString());
  const sev = scoreToSeverity(score);
  const id = useRef(`dial-${Math.random().toString(36).slice(2)}`).current;

  useEffect(() => {
    const controls = animate(mv, score, { duration: 1.1, ease: [0.2, 0.8, 0.2, 1] });
    return () => controls.stop();
  }, [score, mv]);

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="var(--sev-low)" />
            <stop offset="45%" stopColor="var(--sev-medium)" />
            <stop offset="75%" stopColor="var(--sev-high)" />
            <stop offset="100%" stopColor="var(--sev-critical)" />
          </linearGradient>
        </defs>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--line)" strokeWidth="8" />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={`url(#${id})`}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={c}
          style={{ strokeDashoffset: offset }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <motion.span className="font-display text-[28px] font-[750] leading-none" style={{ color: sevColor[sev] }}>
          {text}
        </motion.span>
        <span className="mt-1 text-[11px] text-ink-3">{label}</span>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------ CountUp */

export function CountUp({ value, className }: { value: number; className?: string }) {
  const mv = useMotionValue(0);
  const rounded = useTransform(mv, (v) => Math.round(v).toLocaleString());
  useEffect(() => {
    const c = animate(mv, value, { duration: 0.9, ease: [0.2, 0.8, 0.2, 1] });
    return () => c.stop();
  }, [value, mv]);
  return <motion.span className={className}>{rounded}</motion.span>;
}

/* ------------------------------------------------------------ HeatBar */

/** A horizontal meter whose fill reveals the thermal gradient up to `value`. */
export function HeatBar({ value, className }: { value: number; className?: string }) {
  return (
    <div className={cn('relative h-1.5 overflow-hidden rounded-full bg-line', className)}>
      <motion.div
        className="thermal absolute inset-y-0 left-0 rounded-full"
        style={{ backgroundSize: `${Math.max(100, 10000 / Math.max(value, 1))}% 100%` }}
        initial={{ width: 0 }}
        animate={{ width: `${Math.max(2, Math.min(100, value))}%` }}
        transition={{ duration: 0.8, ease: [0.2, 0.8, 0.2, 1] }}
      />
    </div>
  );
}
