import React, { useId } from 'react';
import { motion } from 'motion/react';

/**
 * The Cipher mark: an open aperture (the "C") with a hot point where the
 * signal exits. When animated, the arc draws itself and the point pulses.
 */
export function CipherMark({ size = 32, animated = false }: { size?: number; animated?: boolean }) {
  const id = useId().replace(/:/g, '');
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="shrink-0">
      <defs>
        <linearGradient id={`g${id}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="var(--accent)" />
          <stop offset="0.55" stopColor="var(--sev-high)" />
          <stop offset="1" stopColor="var(--sev-critical)" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="9" fill="var(--bg-raised)" stroke="var(--line)" />
      <motion.path
        d="M22 10.5a8 8 0 1 0 0 11"
        stroke={`url(#g${id})`}
        strokeWidth="3.2"
        fill="none"
        strokeLinecap="round"
        initial={animated ? { pathLength: 0 } : false}
        animate={{ pathLength: 1 }}
        transition={{ duration: 0.9, ease: [0.2, 0.8, 0.2, 1] }}
      />
      <motion.circle
        cx="22"
        cy="16"
        r="2.4"
        fill="var(--sev-critical)"
        animate={animated ? { scale: [1, 1.35, 1], opacity: [1, 0.7, 1] } : undefined}
        transition={animated ? { duration: 1.8, repeat: Infinity, ease: 'easeInOut' } : undefined}
        style={{ transformOrigin: '22px 16px' }}
      />
    </svg>
  );
}
