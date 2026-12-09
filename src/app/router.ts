import { useSyncExternalStore } from 'react';

/**
 * Tiny hash router: #/screen/optional-param?query
 * Keeps the current screen across reloads and makes every view linkable.
 */
function read() {
  const h = window.location.hash.replace(/^#\/?/, '');
  const [path, query = ''] = h.split('?');
  const [screen = 'overview', ...rest] = path.split('/').filter(Boolean);
  return { screen, param: rest.length ? decodeURIComponent(rest.join('/')) : undefined, query: new URLSearchParams(query) };
}

let snapshot = read();
const listeners = new Set<() => void>();
window.addEventListener('hashchange', () => {
  snapshot = read();
  listeners.forEach((l) => l());
});

export function useRoute() {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => snapshot,
  );
}

export function navigate(screen: string, param?: string, query?: Record<string, string>) {
  const q = query ? `?${new URLSearchParams(query).toString()}` : '';
  window.location.hash = `/${screen}${param ? `/${encodeURIComponent(param)}` : ''}${q}`;
}
