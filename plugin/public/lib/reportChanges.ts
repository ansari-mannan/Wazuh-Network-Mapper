// The report's "Changes since the last scan": the newest two scans of the
// history, in the words the page, the print and both exports share.
import { useMemo } from 'react';
import { useHistoryChanges, useHistoryIndex } from './history';
import { NodeLevel } from './riskRule';
import { ChangedAsset, ScanChanges, scanChanges, SKIPPED_TITLE } from './scanChanges';

export interface ChangeItem {
  asset: ChangedAsset;
  /** the CVE found or fixed */
  cve?: string;
  /** what the asset's risk went from and to */
  from?: NodeLevel;
  to?: NodeLevel;
}
export type ChangeGroup = { title: string; items: ChangeItem[] };

export type ReportChanges =
  | { state: 'loading' }
  | { state: 'none' }
  | { state: 'error'; message: string }
  | { state: 'ready'; since: string; cvesCompared: boolean; groups: ChangeGroup[] };

export const NO_EARLIER_SCAN = 'No earlier scan to compare with.';

/** The groups that have anything in them, in the order shown. */
export function changeGroups(c: ScanChanges): ChangeGroup[] {
  const assets = (list: ChangedAsset[]) => list.map((asset) => ({ asset }));
  const cves = (list: ScanChanges['newCves']) => (list || []).flatMap(({ asset, cves: ids }) => ids.map((cve) => ({ asset, cve })));
  return [
    { title: 'New CVEs', items: cves(c.newCves) },
    { title: 'Fixed CVEs', items: cves(c.goneCves) },
    { title: 'Risk tier changed', items: c.riskChanged },
    { title: 'New devices', items: assets(c.added) },
    { title: 'Removed devices', items: assets(c.removed) },
    { title: SKIPPED_TITLE, items: assets(c.skipped) },
  ].filter((g) => g.items.length > 0);
}

export function useReportChanges(): ReportChanges {
  const { index, error: indexError } = useHistoryIndex();
  const latest = index && index.length > 1 ? index[0].id : null;
  const { data, error: dataError } = useHistoryChanges(latest);
  const error = indexError || dataError;
  return useMemo(() => {
    if (error) return { state: 'error', message: error };
    if (!index || (latest && !data)) return { state: 'loading' };
    if (!data?.previous) return { state: 'none' };
    const changes = scanChanges(data.previous, data.current);
    return { state: 'ready', since: data.previous.entry.time, cvesCompared: changes.newCves !== null, groups: changeGroups(changes) };
  }, [index, latest, data, error]);
}
