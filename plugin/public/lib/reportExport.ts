// The vulnerability report as data: a CSV with one row per finding,
// configuration finding and change, and a JSON document. Both hold what the
// filters show, without the page's limits on assets and CVEs.
import { AssetReport } from './report';
import { ChangeItem, NO_EARLIER_SCAN, ReportChanges } from './reportChanges';
import { NODE_LEVEL_LABELS } from './riskRule';

const COLUMNS = [
  'record', 'type', 'asset', 'ip', 'tier', 'ovss', 'severity', 'cve', 'cvss', 'epss', 'kev', 'source', 'package', 'version', 'detail',
] as const;
type Row = Partial<Record<typeof COLUMNS[number], string | number | boolean | null | undefined>>;

/**
 * One CSV cell. Host names and packages come from the network, so text a
 * spreadsheet would run as a formula gets an apostrophe in front.
 */
function cell(value: Row[keyof Row]): string {
  if (value === null || value === undefined) return '';
  if (typeof value !== 'string') return String(value);
  const text = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

const riskText = (i: ChangeItem) => (i.from && i.to ? `${NODE_LEVEL_LABELS[i.from]} to ${NODE_LEVEL_LABELS[i.to]}` : undefined);

/** Why there are no changes to list; null when there are. */
function changesNote(changes: ReportChanges): string | null {
  if (changes.state === 'none') return NO_EARLIER_SCAN;
  if (changes.state === 'error') return `The scan history could not be read: ${changes.message}`;
  if (changes.state === 'loading') return 'The scan history was not read.';
  return null;
}

function changeRows(changes: ReportChanges): Row[] {
  const note = changesNote(changes);
  if (note || changes.state !== 'ready') return [{ record: 'change', detail: note }];
  if (!changes.groups.length) return [{ record: 'change', detail: 'Nothing changed.' }];
  return changes.groups.flatMap((g) =>
    g.items.map((i) => ({ record: 'change', type: g.title, asset: i.asset.name, cve: i.cve, detail: riskText(i) }))
  );
}

export function reportCsv(reports: AssetReport[], changes: ReportChanges): string {
  const rows: Row[] = reports.flatMap((r) => [
    ...r.cves.map((c) => ({
      record: 'finding', type: 'CVE', asset: r.name, ip: r.node.ip, tier: c.tier, ovss: c.score, severity: c.severity, cve: c.cve,
      cvss: c.cvss, epss: c.epss, kev: c.kev, source: c.source, package: c.package, version: c.version,
    })),
    ...r.configFindings.map((f) => ({
      record: 'finding', type: 'Configuration', asset: r.name, ip: r.node.ip, severity: f.severity || 'advisory', detail: f.title,
    })),
  ]);
  return [[...COLUMNS], ...[...rows, ...changeRows(changes)].map((row: Row) => COLUMNS.map((c) => row[c]))]
    .map((cells) => cells.map(cell).join(','))
    .join('\r\n');
}

export function reportJson(reports: AssetReport[], changes: ReportChanges, scanTime: string | null, filters: string[]): string {
  const doc = {
    report: 'Vulnerability Assessment Report',
    scan_time: scanTime,
    filters,
    assets: reports.map((r) => ({
      id: r.id,
      name: r.name,
      ip: r.node.ip,
      managed: r.managed,
      tier: r.node.node_tier ?? null,
      ovss: r.ovss,
      cves: r.cves.map(({ description, ...c }) => c),
      configuration_findings: r.configFindings.map(({ id, title, severity, remediation }) => ({ id, title, severity, remediation })),
    })),
    changes:
      changes.state === 'ready'
        ? { since: changes.since, cves_compared: changes.cvesCompared, groups: changes.groups }
        : { note: changesNote(changes) },
  };
  return JSON.stringify(doc, null, 2);
}
