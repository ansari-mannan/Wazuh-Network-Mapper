// What the map remembers in this browser: its switches, and where the user
// dragged nodes to, per view. Storage can be missing or throw (private mode,
// blocked site data): then nothing is remembered.
const PREFIX = 'vulnmapper.map.';

export function recall<T>(key: string, fallback: T): T {
  try {
    const text = window.localStorage.getItem(PREFIX + key);
    return text === null ? fallback : (JSON.parse(text) as T);
  } catch {
    return fallback;
  }
}

export function remember(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(PREFIX + key, JSON.stringify(value));
  } catch {
    // not remembered
  }
}

type Positions = Map<string, { x: number; y: number }>;

/** The dragged positions of one view, for the graph of this scan only. */
export function recallPositions(mode: string, scan: string): Positions {
  const saved = recall<{ scan?: string; at?: Array<[string, { x: number; y: number }]> } | null>(`positions.${mode}`, null);
  return new Map(saved?.scan === scan && Array.isArray(saved.at) ? saved.at : []);
}

export function rememberPositions(mode: string, scan: string, at: Positions): void {
  remember(`positions.${mode}`, { scan, at: [...at] });
}
