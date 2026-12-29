import { DEFAULT_FILTERS, filterBadges, resultText, sameFilters, withoutFilter } from './reportFilters';

const name = (id: string) => id.toUpperCase();

describe('staged report filters', () => {
  it('compares filter sets, ignoring severity order', () => {
    expect(sameFilters(DEFAULT_FILTERS, { ...DEFAULT_FILTERS })).toBe(true);
    expect(sameFilters(DEFAULT_FILTERS, { ...DEFAULT_FILTERS, severities: [...DEFAULT_FILTERS.severities].reverse() })).toBe(true);
    expect(sameFilters(DEFAULT_FILTERS, { ...DEFAULT_FILTERS, severities: ['critical'] })).toBe(false);
    expect(sameFilters(DEFAULT_FILTERS, { ...DEFAULT_FILTERS, topN: 5 })).toBe(false);
    expect(sameFilters(DEFAULT_FILTERS, { ...DEFAULT_FILTERS, onPath: true })).toBe(false);
  });

  it('gives no badge for the defaults', () => {
    expect(filterBadges(DEFAULT_FILTERS, name)).toEqual([]);
  });

  it('gives one badge per narrowing filter, Top N only without a device', () => {
    const f = { ...DEFAULT_FILTERS, topN: 5, search: ' web ', severities: ['high' as const, 'critical' as const], sources: ['wazuh' as const], onPath: true };
    expect(filterBadges(f, name).map((b) => b.label)).toEqual([
      'Search: web',
      'Top 5',
      'Severity: Critical, High',
      'Source: Wazuh agent',
      'On an attack path',
    ]);
    expect(filterBadges({ ...f, assetId: 'a1' }, name).map((b) => b.label).slice(0, 3)).toEqual(['Search: web', 'Device: A1', 'Severity: Critical, High']);
  });

  it('removes one filter back to its default', () => {
    const f = { ...DEFAULT_FILTERS, severities: ['low' as const], sources: ['nvd' as const] };
    expect(withoutFilter(f, 'sources')).toEqual({ ...f, sources: DEFAULT_FILTERS.sources });
    expect(withoutFilter(f, 'severities').severities).toEqual(DEFAULT_FILTERS.severities);
  });

  it('counts what is shown', () => {
    expect(resultText(3, 41)).toBe('Showing 3 assets, 41 findings');
    expect(resultText(1, 1)).toBe('Showing 1 asset, 1 finding');
  });
});
