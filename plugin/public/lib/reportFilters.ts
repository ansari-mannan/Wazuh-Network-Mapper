// The vulnerability report's staged filters: the controls edit a draft, and
// the report shows only what was applied (Apply, Enter, Reset or removing a
// badge). No React, no theme: unit tested.
import { ALL_FILTERS, ReportFilters, SEVERITIES, SOURCE_LABEL, SOURCES } from './report';

export interface StagedFilters extends ReportFilters {
  /** show this asset alone, in detail */
  assetId: string | null;
  /** how many assets the ranked view lists */
  topN: number;
}

export const DEFAULT_FILTERS: StagedFilters = {
  assetId: null,
  ...ALL_FILTERS,
  topN: 10,
};

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((v) => b.includes(v));

/** Whether two filter sets show the same report (the order of a choice does not matter). */
export function sameFilters(a: StagedFilters, b: StagedFilters): boolean {
  return (
    a.assetId === b.assetId &&
    a.search.trim() === b.search.trim() &&
    a.onPath === b.onPath &&
    a.topN === b.topN &&
    sameSet(a.severities, b.severities) &&
    sameSet(a.sources, b.sources)
  );
}

export type FilterKey = keyof StagedFilters;

export interface FilterBadge {
  key: FilterKey;
  label: string;
}

const capitalised = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/**
 * The applied filters that narrow the report, one badge each. Top N means
 * nothing once one asset is chosen.
 */
export function filterBadges(f: StagedFilters, assetName: (id: string) => string): FilterBadge[] {
  const badges: FilterBadge[] = [];
  if (f.search.trim()) badges.push({ key: 'search', label: `Search: ${f.search.trim()}` });
  if (f.assetId) badges.push({ key: 'assetId', label: `Device: ${assetName(f.assetId)}` });
  if (!f.assetId && f.topN !== DEFAULT_FILTERS.topN) badges.push({ key: 'topN', label: `Top ${f.topN}` });
  if (f.severities.length < SEVERITIES.length) {
    const shown = SEVERITIES.filter((s) => f.severities.includes(s)).map(capitalised);
    badges.push({ key: 'severities', label: `Severity: ${shown.join(', ') || 'none'}` });
  }
  if (f.sources.length < SOURCES.length) {
    const shown = SOURCES.filter((v) => f.sources.includes(v)).map((v) => SOURCE_LABEL[v]);
    badges.push({ key: 'sources', label: `Source: ${shown.join(', ') || 'none'}` });
  }
  if (f.onPath) badges.push({ key: 'onPath', label: 'On an attack path' });
  return badges;
}

/** The filters with one of them back at its default (a removed badge). */
export function withoutFilter(f: StagedFilters, key: FilterKey): StagedFilters {
  return { ...f, [key]: DEFAULT_FILTERS[key] };
}

/** "Showing 3 assets, 41 findings" for the report as filtered. */
export function resultText(assets: number, findings: number): string {
  const n = (count: number, word: string) => `${count} ${word}${count === 1 ? '' : 's'}`;
  return `Showing ${n(assets, 'asset')}, ${n(findings, 'finding')}`;
}
