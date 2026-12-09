import React, { useState } from 'react';
import { Dialog } from '../ui/overlays';
import { Button, Field, Input, Segmented } from '../ui/primitives';
import { authService } from '../services/authService';
import { useStore } from '../state/store';

type Mode = 'signin' | 'signup';

export function AuthDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { signedIn, backend } = useStore();
  const [mode, setMode] = useState<Mode>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [org, setOrg] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const user =
        mode === 'signin'
          ? await authService.login({ email, password })
          : await authService.register({ email, password, display_name: name, organization_name: org || undefined });
      signedIn(user);
      setPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Something went wrong. Try again.');
    } finally {
      setBusy(false);
    }
  };

  const pwHint = 'At least 8 characters with upper and lower case, a number and a symbol.';

  return (
    <Dialog open={open} onClose={onClose} title={mode === 'signin' ? 'Sign in' : 'Create your account'} description="Signing in syncs your targets with your team's server." size="sm">
      {!backend.online ? (
        <div className="space-y-3 text-sm text-ink-2">
          <p>The backend isn't running, so accounts aren't available right now. Everything else works locally.</p>
          <p className="text-ink-3">
            Start it with <code className="rounded bg-sunken px-1.5 py-0.5 font-mono text-[12.5px]">uvicorn app.main:app --port 8000</code> from the backend folder.
          </p>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <Segmented
            id="auth-mode"
            value={mode}
            onChange={(m) => {
              setMode(m);
              setError(null);
            }}
            options={[
              { value: 'signin', label: 'Sign in' },
              { value: 'signup', label: 'Create account' },
            ]}
          />
          {mode === 'signup' && (
            <>
              <Field label="Your name">
                <Input value={name} onChange={(e) => setName(e.target.value)} required autoComplete="name" />
              </Field>
              <Field label="Team or company" hint="Optional. Creates a workspace your teammates can join.">
                <Input value={org} onChange={(e) => setOrg(e.target.value)} autoComplete="organization" />
              </Field>
            </>
          )}
          <Field label="Work email">
            <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" />
          </Field>
          <Field label="Password" hint={mode === 'signup' ? pwHint : undefined}>
            <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required autoComplete={mode === 'signin' ? 'current-password' : 'new-password'} />
          </Field>
          {error && <p className="rounded-lg bg-high/10 px-3 py-2 text-[13px] text-high">{error}</p>}
          <Button type="submit" variant="primary" className="w-full" size="lg" loading={busy}>
            {mode === 'signin' ? 'Sign in' : 'Create account'}
          </Button>
        </form>
      )}
    </Dialog>
  );
}
