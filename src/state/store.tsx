import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AuditLogEntry,
  CopilotMessage,
  InvestigationCase,
  InvestigationResult,
  IOCItem,
  KnowledgeDoc,
  SecurityTarget,
  UserProfile,
} from '../types';
import { load, save, clearAll } from '../lib/storage';
import { nowIso, uid } from '../lib/format';
import { probeBackend, type BackendStatus } from '../services/api';
import { authService } from '../services/authService';
import { targetsService } from '../services/targetsService';
import { DEMO_ACTIVE_CASES, DEMO_IOC_LIST, DEMO_TARGETS, DEMO_DOCUMENTS } from '../data/mockData';

export type Theme = 'dark' | 'light';
export type ToastTone = 'success' | 'info' | 'error';
export interface Toast {
  id: string;
  message: string;
  tone: ToastTone;
  action?: { label: string; run: () => void };
}

interface Store {
  theme: Theme;
  setTheme: (t: Theme) => void;
  backend: BackendStatus;
  refreshBackend: () => Promise<void>;

  user: UserProfile | null;
  signedIn: (u: UserProfile) => void;
  signOut: () => Promise<void>;

  targets: SecurityTarget[];
  activeTarget: SecurityTarget | null;
  setActiveTarget: (id: string | null) => void;
  addTargets: (items: SecurityTarget[]) => Promise<void>;
  updateTarget: (id: string, patch: Partial<SecurityTarget>) => void;
  removeTarget: (id: string) => Promise<void>;

  iocs: IOCItem[];
  saveIoc: (ioc: Partial<IOCItem> & { value: string; type: IOCItem['type'] }) => void;
  updateIoc: (id: string, patch: Partial<IOCItem>) => void;
  removeIoc: (id: string) => void;

  cases: InvestigationCase[];
  createCase: (c: Partial<InvestigationCase> & { title: string }) => InvestigationCase;
  updateCase: (id: string, patch: Partial<InvestigationCase>) => void;

  results: Record<string, InvestigationResult>;
  recordResult: (r: InvestigationResult) => void;

  docs: KnowledgeDoc[];
  addDoc: (d: KnowledgeDoc) => void;
  removeDoc: (id: string) => void;

  chat: CopilotMessage[];
  setChat: React.Dispatch<React.SetStateAction<CopilotMessage[]>>;

  audit: AuditLogEntry[];
  log: (event: AuditLogEntry['event'], details: string) => void;

  toasts: Toast[];
  toast: (message: string, tone?: ToastTone, action?: Toast['action']) => void;
  dismissToast: (id: string) => void;

  loadSamples: () => void;
  resetWorkspace: () => void;
}

const Ctx = createContext<Store | null>(null);

export function useStore(): Store {
  const s = useContext(Ctx);
  if (!s) throw new Error('useStore must be used inside <StoreProvider>');
  return s;
}

/** useState that mirrors itself to localStorage. */
function usePersisted<T>(key: string, initial: T) {
  const [v, setV] = useState<T>(() => load(key, initial));
  useEffect(() => save(key, v), [key, v]);
  return [v, setV] as const;
}

export function StoreProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(
    () => (document.documentElement.dataset.theme as Theme) || 'dark',
  );
  const [backend, setBackend] = useState<BackendStatus>({ checked: false, online: false, ai: false, connectors: [] });
  const [user, setUser] = usePersisted<UserProfile | null>('user', null);
  const [targets, setTargets] = usePersisted<SecurityTarget[]>('targets', []);
  const [activeId, setActiveId] = usePersisted<string | null>('activeTarget', null);
  const [iocs, setIocs] = usePersisted<IOCItem[]>('iocs', []);
  const [cases, setCases] = usePersisted<InvestigationCase[]>('cases', []);
  const [results, setResults] = usePersisted<Record<string, InvestigationResult>>('results', {});
  const [docs, setDocs] = usePersisted<KnowledgeDoc[]>('docs', []);
  const [chat, setChat] = usePersisted<CopilotMessage[]>('chat', []);
  const [audit, setAudit] = usePersisted<AuditLogEntry[]>('audit', []);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const userRef = useRef(user);
  userRef.current = user;

  const synced = Boolean(user && backend.online);

  /* --------------------------------------------------------- utilities */

  const dismissToast = useCallback((id: string) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const toast = useCallback(
    (message: string, tone: ToastTone = 'success', action?: Toast['action']) => {
      const id = uid('t');
      setToasts((t) => [...t.slice(-3), { id, message, tone, action }]);
      setTimeout(() => dismissToast(id), action ? 6500 : 4200);
    },
    [dismissToast],
  );

  const log = useCallback(
    (event: AuditLogEntry['event'], details: string) => {
      setAudit((a) =>
        [
          {
            id: uid('aud'),
            timestamp: nowIso(),
            event,
            actor: userRef.current?.name ?? 'Guest',
            details,
            classification: 'TLP:AMBER' as const,
          },
          ...a,
        ].slice(0, 500),
      );
    },
    [setAudit],
  );

  const setTheme = useCallback((t: Theme) => {
    document.documentElement.dataset.theme = t;
    try {
      localStorage.setItem('cipher.theme', t);
    } catch {
      /* ignore */
    }
    setThemeState(t);
  }, []);

  /* ----------------------------------------------------------- backend */

  const refreshBackend = useCallback(async () => {
    setBackend(await probeBackend());
  }, []);

  useEffect(() => {
    refreshBackend();
    const id = setInterval(refreshBackend, 60_000);
    return () => clearInterval(id);
  }, [refreshBackend]);

  // Restore a cookie session when the backend comes online.
  useEffect(() => {
    if (!backend.online) return;
    authService.getMe().then(async (u) => {
      const me = u ?? (await authService.refresh());
      if (me) setUser(me);
      else if (userRef.current) setUser(null); // stale local profile, session gone
    });
  }, [backend.online, setUser]);

  // Pull the server copy of targets once signed in.
  useEffect(() => {
    if (!synced) return;
    targetsService
      .list()
      .then((server) => {
        setTargets((local) => {
          const serverValues = new Set(server.map((s) => s.value.toLowerCase()));
          const localOnly = local.filter((l) => !serverValues.has(l.value.toLowerCase()) && !isUuid(l.id));
          return [...server, ...localOnly];
        });
      })
      .catch(() => toast('Your targets could not be loaded from the server. Showing the copy on this device.', 'error'));
  }, [synced, setTargets, toast]);

  /* -------------------------------------------------------------- auth */

  const signedIn = useCallback(
    (u: UserProfile) => {
      setUser(u);
      log('LOGIN', `Signed in as ${u.email}`);
      toast(`Signed in as ${u.name}`);
    },
    [setUser, log, toast],
  );

  const signOut = useCallback(async () => {
    log('LOGOUT', 'Signed out');
    await authService.logout();
    setUser(null);
    toast('Signed out. Your local workspace is still here.', 'info');
  }, [setUser, log, toast]);

  /* ----------------------------------------------------------- targets */

  const addTargets = useCallback(
    async (items: SecurityTarget[]) => {
      let saved = items;
      if (synced) {
        try {
          saved = await Promise.all(items.map((t) => targetsService.create(t).catch(() => t)));
        } catch {
          /* keep local */
        }
      }
      setTargets((prev) => {
        const byValue = new Map(prev.map((p) => [p.value.toLowerCase(), p]));
        for (const t of saved) byValue.set(t.value.toLowerCase(), { ...byValue.get(t.value.toLowerCase()), ...t });
        const fresh = saved.map((s) => byValue.get(s.value.toLowerCase())!);
        const rest = prev.filter((p) => !saved.some((s) => s.value.toLowerCase() === p.value.toLowerCase()));
        return [...fresh, ...rest];
      });
      if (saved[0]) setActiveId(saved[0].id);
      log('TARGET_ADDED', saved.length === 1 ? `Added target ${saved[0].value}` : `Added ${saved.length} targets`);
    },
    [synced, setTargets, setActiveId, log],
  );

  const updateTarget = useCallback(
    (id: string, patch: Partial<SecurityTarget>) => {
      setTargets((prev) => prev.map((t) => (t.id === id ? { ...t, ...patch } : t)));
      if (synced && isUuid(id)) targetsService.update(id, patch).catch(() => undefined);
    },
    [synced, setTargets],
  );

  const removeTarget = useCallback(
    async (id: string) => {
      const t = targets.find((x) => x.id === id);
      if (synced && isUuid(id)) {
        try {
          await targetsService.remove(id);
        } catch {
          toast('The server refused to delete this target. You may not have permission.', 'error');
          return;
        }
      }
      setTargets((prev) => prev.filter((x) => x.id !== id));
      if (activeId === id) setActiveId(null);
      if (t) log('TARGET_REMOVED', `Removed target ${t.value}`);
    },
    [targets, synced, activeId, setTargets, setActiveId, log, toast],
  );

  /* -------------------------------------------------------------- iocs */

  const saveIoc: Store['saveIoc'] = useCallback(
    (ioc) => {
      setIocs((prev) => {
        const existing = prev.find((p) => p.value.toLowerCase() === ioc.value.toLowerCase());
        if (existing) return prev.map((p) => (p === existing ? { ...p, ...ioc, lastSeen: nowIso() } : p));
        const item: IOCItem = {
          id: uid('ioc'),
          threatType: 'Unclassified',
          confidence: 50,
          severity: 'medium',
          firstSeen: nowIso(),
          lastSeen: nowIso(),
          source: 'Analyst',
          tags: [],
          status: 'investigating',
          maliciousHits: 0,
          totalHits: 0,
          associatedIncidents: [],
          ...ioc,
        };
        return [item, ...prev];
      });
      log('IOC_SAVED', `Saved indicator ${ioc.value}`);
    },
    [setIocs, log],
  );

  const updateIoc = useCallback(
    (id: string, patch: Partial<IOCItem>) => setIocs((p) => p.map((i) => (i.id === id ? { ...i, ...patch } : i))),
    [setIocs],
  );
  const removeIoc = useCallback(
    (id: string) => {
      setIocs((p) => p.filter((i) => i.id !== id));
      log('IOC_REMOVED', `Removed indicator ${id}`);
    },
    [setIocs, log],
  );

  /* ------------------------------------------------------------- cases */

  const createCase: Store['createCase'] = useCallback(
    (c) => {
      const n = 1000 + Math.floor(Math.random() * 9000);
      const item: InvestigationCase = {
        id: uid('case'),
        caseNumber: `INC-${n}`,
        status: 'open',
        severity: 'medium',
        leadAnalyst: userRef.current?.name ?? 'Unassigned',
        createdAt: nowIso(),
        updatedAt: nowIso(),
        summary: '',
        targetAssets: [],
        iocs: [],
        mitreTactics: [],
        assignedAiAgent: 'Cipher copilot',
        blastRadiusScore: 0,
        timeline: [{ time: nowIso(), event: 'Case opened', source: 'Cipher' }],
        ...c,
      };
      setCases((p) => [item, ...p]);
      log('CASE_CREATED', `Opened ${item.caseNumber}: ${item.title}`);
      return item;
    },
    [setCases, log],
  );

  const updateCase = useCallback(
    (id: string, patch: Partial<InvestigationCase>) =>
      setCases((p) => p.map((c) => (c.id === id ? { ...c, ...patch, updatedAt: nowIso() } : c))),
    [setCases],
  );

  /* ----------------------------------------------------------- results */

  const recordResult = useCallback(
    (r: InvestigationResult) => {
      setResults((p) => ({ ...p, [r.target.toLowerCase()]: r }));
      const t = targets.find((x) => x.value.toLowerCase() === r.target.toLowerCase());
      const patch: Partial<SecurityTarget> = {
        threatScore: r.score,
        verdict: r.verdict,
        riskLevel: r.threatLevel,
        confidence: r.confidence,
        status: 'INVESTIGATED',
        lastScannedAt: r.finishedAt,
        lastAnalyzed: r.finishedAt,
      };
      // An empty investigation (no source answered) must not wipe an existing score.
      if (t && r.sourcesAnswered > 0) updateTarget(t.id, patch);
      else if (t) updateTarget(t.id, { lastScannedAt: r.finishedAt });
      log('TOOL_EXECUTED', `Investigated ${r.target}: ${r.threatLevel.toLowerCase()} (${r.mode})`);
    },
    [targets, setResults, updateTarget, log],
  );

  /* -------------------------------------------------------------- docs */

  const addDoc = useCallback(
    (d: KnowledgeDoc) => {
      setDocs((p) => [d, ...p.filter((x) => x.name !== d.name)]);
      log('DOCUMENT_UPLOADED', `Added ${d.name} to knowledge`);
    },
    [setDocs, log],
  );
  const removeDoc = useCallback((id: string) => setDocs((p) => p.filter((d) => d.id !== id)), [setDocs]);

  /* ----------------------------------------------------------- samples */

  const loadSamples = useCallback(() => {
    const now = Date.now();
    const stamp = (minsAgo: number) => new Date(now - minsAgo * 60000).toISOString();
    setTargets((p) => {
      const have = new Set(p.map((t) => t.value.toLowerCase()));
      const add = DEMO_TARGETS.filter((t) => !have.has(t.value.toLowerCase())).map((t, i) => ({
        ...t,
        addedAt: stamp(30 + i * 90),
        lastScannedAt: stamp(10 + i * 40),
        firstSeen: stamp(600 + i * 120),
      }));
      return [...p, ...add];
    });
    setIocs((p) => {
      const have = new Set(p.map((t) => t.value.toLowerCase()));
      return [
        ...p,
        ...DEMO_IOC_LIST.filter((t) => !have.has(t.value.toLowerCase())).map((t, i) => ({
          ...t,
          firstSeen: stamp(2000 + i * 300),
          lastSeen: stamp(5 + i * 50),
        })),
      ];
    });
    setCases((p) =>
      p.some((c) => c.caseNumber === 'INC-8941')
        ? p
        : [
            ...p,
            ...DEMO_ACTIVE_CASES.map((c, i) => ({ ...c, createdAt: stamp(240 + i * 1300), updatedAt: stamp(4 + i * 180) })),
          ],
    );
    setDocs((p) =>
      p.length
        ? p
        : DEMO_DOCUMENTS.map((d) => ({
            id: d.id,
            name: d.title,
            size: d.sampleSnippet.length,
            addedAt: stamp(300),
            text: d.sampleSnippet,
            indicators: [],
          })),
    );
    toast('Sample workspace loaded. Clear it any time in Settings.', 'info');
  }, [setTargets, setIocs, setCases, setDocs, toast]);

  const resetWorkspace = useCallback(() => {
    clearAll();
    setTargets([]);
    setIocs([]);
    setCases([]);
    setResults({});
    setDocs([]);
    setChat([]);
    setAudit([]);
    setActiveId(null);
    toast('Workspace cleared on this device.', 'info');
  }, [setTargets, setIocs, setCases, setResults, setDocs, setChat, setAudit, setActiveId, toast]);

  const activeTarget = useMemo(() => targets.find((t) => t.id === activeId) ?? null, [targets, activeId]);

  const value: Store = {
    theme,
    setTheme,
    backend,
    refreshBackend,
    user,
    signedIn,
    signOut,
    targets,
    activeTarget,
    setActiveTarget: setActiveId,
    addTargets,
    updateTarget,
    removeTarget,
    iocs,
    saveIoc,
    updateIoc,
    removeIoc,
    cases,
    createCase,
    updateCase,
    results,
    recordResult,
    docs,
    addDoc,
    removeDoc,
    chat,
    setChat,
    audit,
    log,
    toasts,
    toast,
    dismissToast,
    loadSamples,
    resetWorkspace,
  };

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

function isUuid(id: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
}
